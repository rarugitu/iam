-- M3 audit pruning (PRD §5.8): verification starts from the newest
-- audit.pruned entry, so finding it must not scan a year of entries.
CREATE INDEX audit_log_pruned ON audit_log (seq) WHERE action = 'audit.pruned';
