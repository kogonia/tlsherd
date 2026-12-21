package postgres

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/kogonia/tlsherd/internal/domain"
	"github.com/kogonia/tlsherd/internal/store"
)

// Managed certificates

const managedCertCols = `id, name, display_name, kind, notes, created_at, updated_at`

func scanManagedCertificate(r rowScanner) (domain.ManagedCertificate, error) {
	var m domain.ManagedCertificate
	err := r.Scan(&m.ID, &m.Name, &m.DisplayName, &m.Kind, &m.Notes,
		&m.CreatedAt, &m.UpdatedAt)
	return m, err
}

func (s *Store) CreateManagedCertificate(ctx context.Context, m *domain.ManagedCertificate) error {
	m.ID = newID(m.ID)
	err := s.q.QueryRow(ctx, `
		INSERT INTO managed_certificates (id, name, display_name, kind, notes)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING created_at, updated_at`,
		m.ID, m.Name, m.DisplayName, m.Kind, m.Notes,
	).Scan(&m.CreatedAt, &m.UpdatedAt)
	return mapErr("create managed certificate", err)
}

func (s *Store) GetManagedCertificate(ctx context.Context, id uuid.UUID) (*domain.ManagedCertificate, error) {
	return queryOne(ctx, s.q, "get managed certificate", scanManagedCertificate,
		`SELECT `+managedCertCols+` FROM managed_certificates WHERE id = $1`, id)
}

func (s *Store) GetManagedCertificateByName(ctx context.Context, name string) (*domain.ManagedCertificate, error) {
	return queryOne(ctx, s.q, "get managed certificate by name", scanManagedCertificate,
		`SELECT `+managedCertCols+` FROM managed_certificates WHERE name = $1`, name)
}

// ListManagedCertificates lists managed certificates ordered by name; empty
// filter fields match everything. DomainID matches via managed_cert_domains.
func (s *Store) ListManagedCertificates(ctx context.Context, f store.ManagedCertFilter) ([]domain.ManagedCertificate, error) {
	return queryAll(ctx, s.q, "list managed certificates", scanManagedCertificate, `
		SELECT `+managedCertCols+` FROM managed_certificates m
		WHERE ($1::text = '' OR m.kind = $1)
		  AND ($2::uuid IS NULL OR EXISTS (
		        SELECT 1 FROM managed_cert_domains d
		        WHERE d.managed_cert_id = m.id AND d.domain_id = $2))
		ORDER BY m.name`, f.Kind, f.DomainID)
}

// UpdateManagedCertificate updates mutable metadata (display name, notes).
// Name and kind are immutable. Domain links use SetManagedCertDomains.
func (s *Store) UpdateManagedCertificate(ctx context.Context, m *domain.ManagedCertificate) error {
	err := s.q.QueryRow(ctx, `
		UPDATE managed_certificates
		SET display_name = $2, notes = $3, updated_at = now()
		WHERE id = $1
		RETURNING updated_at`,
		m.ID, m.DisplayName, m.Notes,
	).Scan(&m.UpdatedAt)
	return mapErr("update managed certificate", err)
}

func (s *Store) DeleteManagedCertificate(ctx context.Context, id uuid.UUID) error {
	return execOne(ctx, s.q, "delete managed certificate",
		`DELETE FROM managed_certificates WHERE id = $1`, id)
}

func (s *Store) ListManagedCertDomainIDs(ctx context.Context, managedCertID uuid.UUID) ([]uuid.UUID, error) {
	return queryAll(ctx, s.q, "list managed cert domains", scanUUID, `
		SELECT domain_id FROM managed_cert_domains
		WHERE managed_cert_id = $1
		ORDER BY domain_id`, managedCertID)
}

// SetManagedCertDomains replaces domain links for the managed certificate.
func (s *Store) SetManagedCertDomains(ctx context.Context, managedCertID uuid.UUID, domainIDs []uuid.UUID) error {
	if _, err := s.q.Exec(ctx, `DELETE FROM managed_cert_domains WHERE managed_cert_id = $1`, managedCertID); err != nil {
		return mapErr("clear managed cert domains", err)
	}
	for _, did := range domainIDs {
		if _, err := s.q.Exec(ctx, `
			INSERT INTO managed_cert_domains (managed_cert_id, domain_id)
			VALUES ($1, $2)`, managedCertID, did); err != nil {
			return mapErr("link managed cert domain", err)
		}
	}
	return nil
}

// Managed certificate versions

const managedVersionCols = `id, managed_cert_id, certificate_id, version, is_current, deploy_asap, resubmit_generation, activated_at,
	deactivated_at, activated_by, reason`

func scanManagedVersion(r rowScanner) (domain.ManagedCertificateVersion, error) {
	var mv domain.ManagedCertificateVersion
	err := r.Scan(&mv.ID, &mv.ManagedCertID, &mv.CertificateID, &mv.Version, &mv.IsCurrent, &mv.DeployASAP,
		&mv.ResubmitGeneration, &mv.ActivatedAt, &mv.DeactivatedAt, &mv.ActivatedBy, &mv.Reason)
	return mv, err
}

// ActivateManagedCertificateVersion makes mv the current version of its managed
// certificate and deactivates the previous one, atomically (the managed
// certificate row is locked to serialize concurrent activations).
//
// If mv.Version <= 0 a new version (max+1) is created. If the version already
// exists (rollback), that row is re-activated and its certificate is kept. On
// return mv carries the stored row.
func (s *Store) ActivateManagedCertificateVersion(ctx context.Context, mv *domain.ManagedCertificateVersion) error {
	return s.withTx(ctx, func(q dbtx) error {
		var locked uuid.UUID
		if err := q.QueryRow(ctx,
			`SELECT id FROM managed_certificates WHERE id = $1 FOR UPDATE`,
			mv.ManagedCertID).Scan(&locked); err != nil {
			return mapErr("lock managed certificate", err)
		}

		activatedAt := time.Now()
		if !mv.ActivatedAt.IsZero() {
			activatedAt = mv.ActivatedAt
		}

		if _, err := q.Exec(ctx, `
			UPDATE managed_certificate_versions SET is_current = false, deactivated_at = $2
			WHERE managed_cert_id = $1 AND is_current`, mv.ManagedCertID, activatedAt); err != nil {
			return mapErr("deactivate current managed certificate version", err)
		}

		version := mv.Version
		if version <= 0 {
			if err := q.QueryRow(ctx, `
				SELECT COALESCE(max(version), 0) + 1 FROM managed_certificate_versions
				WHERE managed_cert_id = $1`, mv.ManagedCertID).Scan(&version); err != nil {
				return mapErr("next managed certificate version", err)
			}
		}

		row := q.QueryRow(ctx, `
			INSERT INTO managed_certificate_versions
				(id, managed_cert_id, certificate_id, version, is_current, deploy_asap, resubmit_generation, activated_at, activated_by, reason)
			VALUES ($1, $2, $3, $4, true, $5, 0, $6, $7, $8)
			ON CONFLICT (managed_cert_id, version) DO UPDATE
			SET is_current = true,
			    deploy_asap = EXCLUDED.deploy_asap,
			    activated_at = EXCLUDED.activated_at,
			    deactivated_at = NULL,
			    activated_by = EXCLUDED.activated_by,
			    reason = EXCLUDED.reason
			RETURNING `+managedVersionCols,
			newID(mv.ID), mv.ManagedCertID, mv.CertificateID, version, mv.DeployASAP, activatedAt, mv.ActivatedBy, mv.Reason)
		got, err := scanManagedVersion(row)
		if err != nil {
			return mapErr("activate managed certificate version", err)
		}
		*mv = got
		return nil
	})
}

func (s *Store) ListManagedCertificateVersions(ctx context.Context, managedCertID uuid.UUID) ([]domain.ManagedCertificateVersion, error) {
	return queryAll(ctx, s.q, "list managed certificate versions", scanManagedVersion,
		`SELECT `+managedVersionCols+` FROM managed_certificate_versions
		 WHERE managed_cert_id = $1 ORDER BY version DESC`, managedCertID)
}

func (s *Store) GetCurrentManagedCertificateVersion(ctx context.Context, managedCertID uuid.UUID) (*domain.ManagedCertificateVersion, error) {
	return queryOne(ctx, s.q, "get current managed certificate version", scanManagedVersion,
		`SELECT `+managedVersionCols+` FROM managed_certificate_versions
		 WHERE managed_cert_id = $1 AND is_current`, managedCertID)
}

// MaxManagedCertVersion returns the highest version of the managed certificate, or 0 if none.
func (s *Store) MaxManagedCertVersion(ctx context.Context, managedCertID uuid.UUID) (int, error) {
	var v int
	err := s.q.QueryRow(ctx,
		`SELECT COALESCE(max(version), 0) FROM managed_certificate_versions WHERE managed_cert_id = $1`,
		managedCertID).Scan(&v)
	return v, mapErr("max managed cert version", err)
}

// SetManagedCertificateDeployASAP sets deploy_asap on the current managed certificate version.
func (s *Store) SetManagedCertificateDeployASAP(ctx context.Context, managedCertID uuid.UUID, deployASAP bool) error {
	return execOne(ctx, s.q, "set managed certificate deploy_asap", `
		UPDATE managed_certificate_versions SET deploy_asap = $2
		WHERE managed_cert_id = $1 AND is_current`, managedCertID, deployASAP)
}

// BumpManagedCertificateResubmit increments resubmit_generation on the current managed certificate version.
func (s *Store) BumpManagedCertificateResubmit(ctx context.Context, managedCertID uuid.UUID) error {
	return execOne(ctx, s.q, "bump managed certificate resubmit", `
		UPDATE managed_certificate_versions SET resubmit_generation = resubmit_generation + 1
		WHERE managed_cert_id = $1 AND is_current`, managedCertID)
}

// CountManagedServersWithSuccessfulApply counts distinct assigned servers that
// reported a successful apply for fingerprint since since (inclusive).
// Managed applies store domain_id NULL; match via details fingerprint and server assignment.
func (s *Store) CountManagedServersWithSuccessfulApply(ctx context.Context, managedCertID uuid.UUID, fingerprint string, since time.Time) (int, error) {
	var n int
	err := s.q.QueryRow(ctx, `
		SELECT COUNT(DISTINCT ar.server_id)
		FROM apply_results ar
		INNER JOIN managed_cert_servers ms ON ms.server_id = ar.server_id AND ms.managed_cert_id = $1
		WHERE ar.status = 'success'
		  AND ar.domain_id IS NULL
		  AND ar.reported_at >= $2
		  AND ar.details->>'fingerprint' = $3`,
		managedCertID, since, fingerprint).Scan(&n)
	return n, mapErr("count managed successful applies", err)
}

// Managed certificate <-> server assignment

const managedServerCols = `managed_cert_id, server_id, install_mode, cert_path, key_path, chain_path,
	fullchain_path, combined_path, restart_override, created_at, updated_at`

func scanManagedCertServer(r rowScanner) (domain.ManagedCertServer, error) {
	var ms domain.ManagedCertServer
	err := r.Scan(&ms.ManagedCertID, &ms.ServerID, &ms.InstallMode, &ms.CertPath, &ms.KeyPath,
		&ms.ChainPath, &ms.FullchainPath, &ms.CombinedPath, &ms.RestartOverride,
		&ms.CreatedAt, &ms.UpdatedAt)
	return ms, err
}

// UpsertManagedCertServer inserts or updates the (managed cert, server) assignment.
// An empty InstallMode defaults to "symlink"; an empty RestartOverride is stored as NULL.
func (s *Store) UpsertManagedCertServer(ctx context.Context, ms *domain.ManagedCertServer) error {
	if ms.InstallMode == "" {
		ms.InstallMode = "symlink"
	}
	err := s.q.QueryRow(ctx, `
		INSERT INTO managed_cert_servers (managed_cert_id, server_id, install_mode, cert_path,
			key_path, chain_path, fullchain_path, combined_path, restart_override)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (managed_cert_id, server_id) DO UPDATE
		SET install_mode = EXCLUDED.install_mode,
		    cert_path = EXCLUDED.cert_path,
		    key_path = EXCLUDED.key_path,
		    chain_path = EXCLUDED.chain_path,
		    fullchain_path = EXCLUDED.fullchain_path,
		    combined_path = EXCLUDED.combined_path,
		    restart_override = EXCLUDED.restart_override,
		    updated_at = now()
		RETURNING created_at, updated_at`,
		ms.ManagedCertID, ms.ServerID, ms.InstallMode, ms.CertPath, ms.KeyPath, ms.ChainPath,
		ms.FullchainPath, ms.CombinedPath, nullableJSON(ms.RestartOverride),
	).Scan(&ms.CreatedAt, &ms.UpdatedAt)
	return mapErr("upsert managed cert server", err)
}

func (s *Store) DeleteManagedCertServer(ctx context.Context, managedCertID, serverID uuid.UUID) error {
	return execOne(ctx, s.q, "delete managed cert server",
		`DELETE FROM managed_cert_servers WHERE managed_cert_id = $1 AND server_id = $2`,
		managedCertID, serverID)
}

func (s *Store) GetManagedCertServer(ctx context.Context, managedCertID, serverID uuid.UUID) (*domain.ManagedCertServer, error) {
	return queryOne(ctx, s.q, "get managed cert server", scanManagedCertServer,
		`SELECT `+managedServerCols+` FROM managed_cert_servers
		 WHERE managed_cert_id = $1 AND server_id = $2`, managedCertID, serverID)
}

func (s *Store) ListManagedCertServersByCert(ctx context.Context, managedCertID uuid.UUID) ([]domain.ManagedCertServer, error) {
	return queryAll(ctx, s.q, "list managed cert servers by cert", scanManagedCertServer,
		`SELECT `+managedServerCols+` FROM managed_cert_servers
		 WHERE managed_cert_id = $1 ORDER BY server_id`, managedCertID)
}

func (s *Store) ListManagedCertServersByServer(ctx context.Context, serverID uuid.UUID) ([]domain.ManagedCertServer, error) {
	return queryAll(ctx, s.q, "list managed cert servers by server", scanManagedCertServer,
		`SELECT `+managedServerCols+` FROM managed_cert_servers
		 WHERE server_id = $1 ORDER BY managed_cert_id`, serverID)
}
