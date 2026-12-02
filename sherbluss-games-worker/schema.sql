PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS games (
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

CREATE TABLE IF NOT EXISTS actions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  room_id TEXT NOT NULL,
  actor_uid TEXT NOT NULL,
  round_no INTEGER NOT NULL,
  action_json TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (room_id) REFERENCES games(room_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_games_status ON games(mode, status, created_at);
CREATE INDEX IF NOT EXISTS idx_actions_room_round ON actions(room_id, round_no, id);
