package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/kogonia/tlsherd/internal/domain"
)

const certCols = `id, fingerprint_sha256, leaf_sha256, subject_cn, sans, issuer_cn, serial, not_before, not_after,
	key_algo, key_bits, cert_path, key_path, chain_path, uploaded_at, uploaded_by`

func scanCertificate(r rowScanner) (domain.Certificate, error) {
	var (
		c    domain.Certificate
		sans []byte
	)
	err := r.Scan(&c.ID, &c.FingerprintSHA256, &c.LeafSHA256, &c.SubjectCN, &sans, &c.IssuerCN, &c.Serial,
		&c.NotBefore, &c.NotAfter, &c.KeyAlgo, &c.KeyBits, &c.CertPath, &c.KeyPath,
		&c.ChainPath, &c.UploadedAt, &c.UploadedBy)
	if err != nil {
		return c, err
	}
	if len(sans) > 0 {
		if err := json.Unmarshal(sans, &c.SANs); err != nil {
			return c, fmt.Errorf("decode sans: %w", err)
		}
	}
	c.SetPresenceFlags()
	return c, nil
}

// UpsertCertificate inserts c, or refreshes metadata and file paths of the
// existing certificate with the same SHA-256 fingerprint (uploaded_at and
// uploaded_by of the original upload are preserved). On return c carries the
// stored ID and upload metadata.
func (s *Store) UpsertCertificate(ctx context.Context, c *domain.Certificate) error {
	sans := c.SANs
	if sans == nil {
		sans = []string{}
	}
	sansJSON, err := json.Marshal(sans)
	if err != nil {
		return fmt.Errorf("postgres: encode sans: %w", err)
	}
	err = s.q.QueryRow(ctx, `
		INSERT INTO certificates (id, fingerprint_sha256, leaf_sha256, subject_cn, sans, issuer_cn, serial,
			not_before, not_after, key_algo, key_bits, cert_path, key_path, chain_path,
			uploaded_at, uploaded_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, COALESCE($15, now()), $16)
		ON CONFLICT (fingerprint_sha256) DO UPDATE
		SET leaf_sha256 = CASE WHEN EXCLUDED.leaf_sha256 <> '' THEN EXCLUDED.leaf_sha256
		                       ELSE certificates.leaf_sha256 END,
		    subject_cn = EXCLUDED.subject_cn,
		    sans = EXCLUDED.sans,
		    issuer_cn = EXCLUDED.issuer_cn,
		    serial = EXCLUDED.serial,
		    not_before = EXCLUDED.not_before,
		    not_after = EXCLUDED.not_after,
		    key_algo = EXCLUDED.key_algo,
		    key_bits = EXCLUDED.key_bits,
		    cert_path = EXCLUDED.cert_path,
		    key_path = CASE WHEN EXCLUDED.key_path <> '' THEN EXCLUDED.key_path
		                    ELSE certificates.key_path END,
		    chain_path = EXCLUDED.chain_path
		RETURNING id, uploaded_at, uploaded_by`,
		newID(c.ID), c.FingerprintSHA256, c.LeafSHA256, c.SubjectCN, sansJSON, c.IssuerCN, c.Serial,
		c.NotBefore, c.NotAfter, c.KeyAlgo, c.KeyBits, c.CertPath, c.KeyPath, c.ChainPath,
		timeOrNil(c.UploadedAt), c.UploadedBy,
	).Scan(&c.ID, &c.UploadedAt, &c.UploadedBy)
	if err != nil {
		return mapErr("upsert certificate", err)
	}
	c.SetPresenceFlags()
	return nil
}

func (s *Store) GetCertificateByFingerprint(ctx context.Context, fp string) (*domain.Certificate, error) {
	return queryOne(ctx, s.q, "get certificate by fingerprint", scanCertificate,
		`SELECT `+certCols+` FROM certificates WHERE fingerprint_sha256 = $1`, fp)
}

func (s *Store) GetCertificate(ctx context.Context, id uuid.UUID) (*domain.Certificate, error) {
	return queryOne(ctx, s.q, "get certificate", scanCertificate,
		`SELECT `+certCols+` FROM certificates WHERE id = $1`, id)
}

// DeleteCertificate removes a certificate row. It returns domain.ErrCertificateInUse
// when domain_certificates or managed_certificate_versions still reference it.
func (s *Store) DeleteCertificate(ctx context.Context, id uuid.UUID) error {
	tag, err := s.q.Exec(ctx, `DELETE FROM certificates WHERE id = $1`, id)
	if err != nil {
		if isFKViolation(err) {
			return fmt.Errorf("%w: %w", domain.ErrCertificateInUse, err)
		}
		return mapErr("delete certificate", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: delete certificate", domain.ErrNotFound)
	}
	return nil
}

// CertificateInUse reports whether the certificate is current for any domain
// or managed certificate.
func (s *Store) CertificateInUse(ctx context.Context, id uuid.UUID) (bool, error) {
	var inUse bool
	err := s.q.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM domain_certificates WHERE certificate_id = $1 AND is_current)
		    OR EXISTS (SELECT 1 FROM managed_certificate_versions WHERE certificate_id = $1 AND is_current)`,
		id).Scan(&inUse)
	return inUse, mapErr("certificate in use", err)
}

// ListExpiringCertificates returns certificates that are current for at least
// one domain and expire at or before the given time, soonest first.
func (s *Store) ListExpiringCertificates(ctx context.Context, before time.Time) ([]domain.Certificate, error) {
	return queryAll(ctx, s.q, "list expiring certificates", scanCertificate, `
		SELECT `+certCols+` FROM certificates c
		WHERE c.not_after <= $1
		  AND EXISTS (SELECT 1 FROM domain_certificates dc
		              WHERE dc.certificate_id = c.id AND dc.is_current)
		ORDER BY c.not_after`, before)
}

// Domain certificates

const domainCertCols = `id, domain_id, certificate_id, version, is_current, deploy_asap, resubmit_generation, activated_at,
	deactivated_at, activated_by, reason`

func scanDomainCertificate(r rowScanner) (domain.DomainCertificate, error) {
	var dc domain.DomainCertificate
	err := r.Scan(&dc.ID, &dc.DomainID, &dc.CertificateID, &dc.Version, &dc.IsCurrent, &dc.DeployASAP,
		&dc.ResubmitGeneration, &dc.ActivatedAt, &dc.DeactivatedAt, &dc.ActivatedBy, &dc.Reason)
	return dc, err
}

// ActivateDomainCertificate makes dc the current certificate of its domain and
// deactivates the previous one, atomically (the domain row is locked to
// serialize concurrent activations).
//
// If dc.Version <= 0 a new version (max+1) is created. If the version already
// exists for the domain (rollback), that row is re-activated and its certificate
// is kept. On return dc carries the stored row.
func (s *Store) ActivateDomainCertificate(ctx context.Context, dc *domain.DomainCertificate) error {
	return s.withTx(ctx, func(q dbtx) error {
		var locked uuid.UUID
		if err := q.QueryRow(ctx, `SELECT id FROM domains WHERE id = $1 FOR UPDATE`, dc.DomainID).Scan(&locked); err != nil {
			return mapErr("lock domain", err)
		}

		activatedAt := time.Now()
		if !dc.ActivatedAt.IsZero() {
			activatedAt = dc.ActivatedAt
		}

		if _, err := q.Exec(ctx, `
			UPDATE domain_certificates SET is_current = false, deactivated_at = $2
			WHERE domain_id = $1 AND is_current`, dc.DomainID, activatedAt); err != nil {
			return mapErr("deactivate current domain certificate", err)
		}

		version := dc.Version
		if version <= 0 {
			if err := q.QueryRow(ctx,
				`SELECT COALESCE(max(version), 0) + 1 FROM domain_certificates WHERE domain_id = $1`,
				dc.DomainID).Scan(&version); err != nil {
				return mapErr("next domain certificate version", err)
			}
		}

		row := q.QueryRow(ctx, `
			INSERT INTO domain_certificates
				(id, domain_id, certificate_id, version, is_current, deploy_asap, resubmit_generation, activated_at, activated_by, reason)
			VALUES ($1, $2, $3, $4, true, $5, 0, $6, $7, $8)
			ON CONFLICT (domain_id, version) DO UPDATE
			SET is_current = true,
			    deploy_asap = EXCLUDED.deploy_asap,
			    activated_at = EXCLUDED.activated_at,
			    deactivated_at = NULL,
			    activated_by = EXCLUDED.activated_by,
			    reason = EXCLUDED.reason
			RETURNING `+domainCertCols,
			newID(dc.ID), dc.DomainID, dc.CertificateID, version, dc.DeployASAP, activatedAt, dc.ActivatedBy, dc.Reason)
		got, err := scanDomainCertificate(row)
		if err != nil {
			return mapErr("activate domain certificate", err)
		}
		*dc = got
		return nil
	})
}

func (s *Store) ListDomainCertificates(ctx context.Context, domainID uuid.UUID) ([]domain.DomainCertificate, error) {
	return queryAll(ctx, s.q, "list domain certificates", scanDomainCertificate,
		`SELECT `+domainCertCols+` FROM domain_certificates WHERE domain_id = $1 ORDER BY version DESC`,
		domainID)
}

func (s *Store) GetCurrentDomainCertificate(ctx context.Context, domainID uuid.UUID) (*domain.DomainCertificate, error) {
	return queryOne(ctx, s.q, "get current domain certificate", scanDomainCertificate,
		`SELECT `+domainCertCols+` FROM domain_certificates WHERE domain_id = $1 AND is_current`,
		domainID)
}

func (s *Store) GetDomainCertificateByVersion(ctx context.Context, domainID uuid.UUID, version int) (*domain.DomainCertificate, error) {
	return queryOne(ctx, s.q, "get domain certificate by version", scanDomainCertificate,
		`SELECT `+domainCertCols+` FROM domain_certificates WHERE domain_id = $1 AND version = $2`,
		domainID, version)
}

// DeleteDomainCertificateVersion removes a non-current history row.
// Returns domain.ErrConflict when the version is current, or ErrNotFound when missing.
func (s *Store) DeleteDomainCertificateVersion(ctx context.Context, domainID uuid.UUID, version int) (uuid.UUID, error) {
	var certID uuid.UUID
	var current bool
	err := s.q.QueryRow(ctx, `
		SELECT certificate_id, is_current FROM domain_certificates
		WHERE domain_id = $1 AND version = $2`, domainID, version).Scan(&certID, &current)
	if err != nil {
		return uuid.Nil, mapErr("get domain certificate version", err)
	}
	if current {
		return uuid.Nil, fmt.Errorf("%w: cannot delete the current certificate version", domain.ErrConflict)
	}
	tag, err := s.q.Exec(ctx,
		`DELETE FROM domain_certificates WHERE domain_id = $1 AND version = $2 AND NOT is_current`,
		domainID, version)
	if err != nil {
		return uuid.Nil, mapErr("delete domain certificate version", err)
	}
	if tag.RowsAffected() == 0 {
		return uuid.Nil, fmt.Errorf("%w: delete domain certificate version", domain.ErrNotFound)
	}
	return certID, nil
}

// CertificateReferenced reports whether any domain or managed certificate
// history row still points at id.
func (s *Store) CertificateReferenced(ctx context.Context, id uuid.UUID) (bool, error) {
	var ref bool
	err := s.q.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM domain_certificates WHERE certificate_id = $1)
		    OR EXISTS (SELECT 1 FROM managed_certificate_versions WHERE certificate_id = $1)`,
		id).Scan(&ref)
	return ref, mapErr("certificate referenced", err)
}

// MaxDomainCertVersion returns the highest version of the domain, or 0 if none.
func (s *Store) MaxDomainCertVersion(ctx context.Context, domainID uuid.UUID) (int, error) {
	var v int
	err := s.q.QueryRow(ctx,
		`SELECT COALESCE(max(version), 0) FROM domain_certificates WHERE domain_id = $1`,
		domainID).Scan(&v)
	return v, mapErr("max domain cert version", err)
}

// SetDomainCertificateDeployASAP sets deploy_asap on the current domain certificate.
func (s *Store) SetDomainCertificateDeployASAP(ctx context.Context, domainID uuid.UUID, deployASAP bool) error {
	return execOne(ctx, s.q, "set domain certificate deploy_asap", `
		UPDATE domain_certificates SET deploy_asap = $2
		WHERE domain_id = $1 AND is_current`, domainID, deployASAP)
}

// BumpDomainCertificateResubmit increments resubmit_generation on the current domain certificate.
func (s *Store) BumpDomainCertificateResubmit(ctx context.Context, domainID uuid.UUID) error {
	return execOne(ctx, s.q, "bump domain certificate resubmit", `
		UPDATE domain_certificates SET resubmit_generation = resubmit_generation + 1
		WHERE domain_id = $1 AND is_current`, domainID)
}

// CountDomainServersWithSuccessfulApply counts distinct assigned servers that
// reported a successful apply for fingerprint since since (inclusive).
func (s *Store) CountDomainServersWithSuccessfulApply(ctx context.Context, domainID uuid.UUID, fingerprint string, since time.Time) (int, error) {
	var n int
	err := s.q.QueryRow(ctx, `
		SELECT COUNT(DISTINCT ar.server_id)
		FROM apply_results ar
		INNER JOIN domain_servers ds ON ds.server_id = ar.server_id AND ds.domain_id = ar.domain_id
		WHERE ar.domain_id = $1
		  AND ar.status = 'success'
		  AND ar.reported_at >= $2
		  AND ar.details->>'fingerprint' = $3`,
		domainID, since, fingerprint).Scan(&n)
	return n, mapErr("count domain successful applies", err)
}
