CREATE TABLE IF NOT EXISTS soc_incidents (
    incident_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    channel TEXT NOT NULL,
    total_risk_score INTEGER NOT NULL,
    trigger_events TEXT NOT NULL,
    action_taken TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS soc_locked_channels (
    channel TEXT PRIMARY KEY,
    locked_at TEXT NOT NULL,
    reason TEXT NOT NULL
);