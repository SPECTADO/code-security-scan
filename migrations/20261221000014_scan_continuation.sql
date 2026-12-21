-- Continuing an unfinished scan as a new linked scan (ADR 0046 D19-D21,
-- docs/design/stage2.md § 32).
--
-- * scans.continues_scan_id: the earlier scan a continuation continues; scans.chain_root_id: the
--   first scan of the chain. Both are set together, only for full and quick scans started by a
--   user (trigger 'manual', so a continuation counts toward the daily cap of its kind with the
--   existing count), and only with a pinned commit (the continuation scans the earlier scan's
--   commit even when the branch moved).
-- * Composite foreign keys keep a link inside one project and one scan kind.
-- * scans_continues_uq: a scan is continued at most once. Together with the per-project
--   advisory lock of scans.start (repo::scans::lock_scan_starts) two concurrent continuations of
--   the same scan cannot both be created; the loser gets a unique violation.
-- * scans.error_code gains 'commit_unavailable' (the pinned commit is gone).
--
-- No grant changes: scanner_app already has INSERT on scans (all columns) and scanner_worker
-- SELECT, INSERT, UPDATE; the grant block of 20261220000012 stays current.

ALTER TABLE scans ADD CONSTRAINT scans_id_project_kind_uq UNIQUE (id, project_id, kind);

ALTER TABLE scans
    ADD COLUMN continues_scan_id uuid NULL,
    ADD COLUMN chain_root_id uuid NULL,
    ADD CONSTRAINT scans_continues_fk FOREIGN KEY (continues_scan_id, project_id, kind)
        REFERENCES scans (id, project_id, kind),
    ADD CONSTRAINT scans_chain_root_fk FOREIGN KEY (chain_root_id, project_id, kind)
        REFERENCES scans (id, project_id, kind),
    ADD CONSTRAINT scans_continuation_shape CHECK (
        (continues_scan_id IS NULL) = (chain_root_id IS NULL)
        AND (continues_scan_id IS NULL OR (
            continues_scan_id <> id AND chain_root_id <> id
            AND kind IN ('full', 'quick') AND trigger = 'manual' AND commit_sha IS NOT NULL)));

CREATE UNIQUE INDEX scans_continues_uq ON scans (continues_scan_id)
    WHERE continues_scan_id IS NOT NULL;
CREATE INDEX scans_chain_root_idx ON scans (chain_root_id)
    WHERE chain_root_id IS NOT NULL;

ALTER TABLE scans DROP CONSTRAINT scans_error_code_check;
ALTER TABLE scans ADD CONSTRAINT scans_error_code_check CHECK (error_code IN (
    'repository_not_public', 'repository_visibility_unknown', 'repository_not_accessible',
    'repository_too_large', 'clone_failed', 'index_failed', 'no_usable_models', 'internal',
    'commit_unavailable'));
