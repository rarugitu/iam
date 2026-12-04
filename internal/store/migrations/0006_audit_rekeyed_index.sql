-- M5 audit re-keying (PRD §5.8): verification and pruning start from the
-- newest audit.rekeyed entry too, so finding it must not scan the log.
CREATE INDEX audit_log_rekeyed ON audit_log (seq) WHERE action = 'audit.rekeyed';
