#!/bin/bash
set -euo pipefail

# Change-aware daily SQLite backup for KeyN with 14-day retention.
# Uses SQLite's online .backup API for a safe, consistent hot snapshot.

DB_PATH="/home/sam/KeyN/Dev/KeyN/auth_server/instance/keyn_auth.db"
BACKUP_DIR="/home/sam/KeyN/Dev/KeyN/backups"
HASH_FILE="$BACKUP_DIR/.last_backup.sha256"
RETENTION_DAYS=14

timestamp() {
    date "+%Y-%m-%d %H:%M:%S"
}

if [ ! -f "$DB_PATH" ]; then
    echo "[$(timestamp)] ERROR: Database not found at $DB_PATH" >&2
    exit 1
fi

mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"

TMP_FILE="$(mktemp "$BACKUP_DIR/.tmp_keyn_auth_XXXXXX.db")"
trap 'rm -f "$TMP_FILE"' EXIT

sqlite3 "$DB_PATH" ".backup '$TMP_FILE'"

NEW_HASH="$(sqlite3 "$TMP_FILE" .dump | sha256sum | awk '{print $1}')"
EXISTING_BACKUP="$(find "$BACKUP_DIR" -maxdepth 1 -name 'keyn_auth_*.db' -print -quit)"

if [ -f "$HASH_FILE" ] && [ -n "$EXISTING_BACKUP" ]; then
    LAST_HASH="$(cat "$HASH_FILE")"
    if [ "$NEW_HASH" = "$LAST_HASH" ]; then
        echo "[$(timestamp)] No new data since last backup — skipping."
        exit 0
    fi
fi

BACKUP_NAME="keyn_auth_$(date +%Y-%m-%d_%H%M%S).db"
BACKUP_PATH="$BACKUP_DIR/$BACKUP_NAME"
mv "$TMP_FILE" "$BACKUP_PATH"
chmod 600 "$BACKUP_PATH"
printf '%s\n' "$NEW_HASH" > "$HASH_FILE"
chmod 600 "$HASH_FILE"

SIZE_BYTES="$(stat -c '%s' "$BACKUP_PATH")"
echo "[$(timestamp)] Saved backup: $BACKUP_NAME ($SIZE_BYTES bytes)"

# Retention cleanup: delete backups older than RETENTION_DAYS,
# but never delete the newest backup file.
NEWEST="$(ls -1t "$BACKUP_DIR"/keyn_auth_*.db 2>/dev/null | head -n 1 || true)"
while IFS= read -r old_file; do
    [ -z "$old_file" ] && continue
    if [ "$old_file" != "$NEWEST" ]; then
        rm -f "$old_file"
        echo "[$(timestamp)] Pruned old backup: $(basename "$old_file")"
    fi
done < <(find "$BACKUP_DIR" -maxdepth 1 -name 'keyn_auth_*.db' -mtime +"$RETENTION_DAYS" -print)
