-- Migration 0002: allow game rooms with 2 or 3 participants.
-- Rebuild both tables to replace the old CHECK constraint while preserving rows
-- and the actions foreign key. Apply once to the existing remote D1 database.
PRAGMA foreign_keys=ON;

CREATE TABLE games_new (
  room_id TEXT PRIMARY KEY,
  mode TEXT NOT NULL CHECK (mode IN ('live','multiplayer')),
  status TEXT NOT NULL DEFAULT 'waiting',
  host_uid TEXT NOT NULL,
  participant_count INTEGER NOT NULL CHECK (participant_count BETWEEN 2 AND 20),
  chat_text TEXT NOT NULL DEFAULT '',
  public_state TEXT NOT NULL DEFAULT '{}',
  private_state TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO games_new
  (room_id,mode,status,host_uid,participant_count,chat_text,public_state,private_state,created_at,updated_at)
SELECT
  room_id,mode,status,host_uid,participant_count,chat_text,public_state,private_state,created_at,updated_at
FROM games;

CREATE TABLE actions_new (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  room_id TEXT NOT NULL,
  actor_uid TEXT NOT NULL,
  round_no INTEGER NOT NULL,
  action_json TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (room_id) REFERENCES games_new(room_id) ON DELETE CASCADE
);

INSERT INTO actions_new (id,room_id,actor_uid,round_no,action_json,created_at)
SELECT id,room_id,actor_uid,round_no,action_json,created_at FROM actions;

DROP TABLE actions;
DROP TABLE games;

ALTER TABLE games_new RENAME TO games;
ALTER TABLE actions_new RENAME TO actions;

CREATE INDEX IF NOT EXISTS idx_games_status ON games(mode,status,created_at);
CREATE INDEX IF NOT EXISTS idx_actions_room_round ON actions(room_id,round_no,id);
