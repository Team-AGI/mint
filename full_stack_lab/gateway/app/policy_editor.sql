-- Re-running bootstrap on an existing gateway must keep drafts and applied rules.
CREATE TABLE IF NOT EXISTS policy_editor_state (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    revision bigint NOT NULL DEFAULT 0,
    draft jsonb,
    active jsonb,
    previous jsonb,
    rollback_ready boolean NOT NULL DEFAULT false,
    updated_at timestamptz,
    updated_by text
);
INSERT INTO policy_editor_state (singleton) VALUES (true) ON CONFLICT DO NOTHING;
