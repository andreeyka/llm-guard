package store

import "fmt"

const schemaVersion = 4

var ddl = schemaDDL()

// Nodes are deleted only with their entire chain. There is no self-referencing
// base foreign key: recursive cascades would hit the SQLite trigger depth limit.
// Future individual eviction must materialize descendants first.
func schemaDDL() string {
	ddl := `
CREATE TABLE IF NOT EXISTS state_meta(singleton INTEGER PRIMARY KEY CHECK(singleton=1),version INTEGER NOT NULL,index_check BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS state_scopes(scope TEXT PRIMARY KEY,body BLOB NOT NULL,entries INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS state_chains(scope TEXT NOT NULL,chain TEXT NOT NULL,expires INTEGER NOT NULL,epoch TEXT NOT NULL,proof BLOB NOT NULL,entries INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(scope,chain),FOREIGN KEY(scope) REFERENCES state_scopes(scope));
CREATE INDEX IF NOT EXISTS state_expiry ON state_chains(expires);
CREATE TABLE IF NOT EXISTS state_snapshots(scope TEXT NOT NULL,response TEXT NOT NULL,chain TEXT NOT NULL,version INTEGER NOT NULL,epoch TEXT NOT NULL,body BLOB NOT NULL,base TEXT,depth INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(scope,response),FOREIGN KEY(scope,chain) REFERENCES state_chains(scope,chain) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS state_snapshot_chain ON state_snapshots(scope,chain);
CREATE TABLE IF NOT EXISTS state_renewals(scope TEXT NOT NULL,chain TEXT NOT NULL,completed TEXT NOT NULL,epoch TEXT NOT NULL,proof BLOB NOT NULL,PRIMARY KEY(scope,chain,completed),FOREIGN KEY(scope,chain) REFERENCES state_chains(scope,chain) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS state_epoch_usage(epoch TEXT PRIMARY KEY,seals INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS state_epochs(epoch TEXT PRIMARY KEY,refs INTEGER NOT NULL DEFAULT 0 CHECK(refs>=0));
`
	// All names are fixed program constants. Counters are updated by SQLite, in
	// the same transaction as inserts, deletions, FK cascades and epoch changes.
	for _, table := range []string{"state_chains", "state_snapshots", "state_renewals"} {
		insert, remove := "", ""
		if table != "state_chains" {
			insert = `UPDATE state_scopes SET entries=entries+1 WHERE scope=NEW.scope; UPDATE state_chains SET entries=entries+1 WHERE scope=NEW.scope AND chain=NEW.chain;`
			remove = `UPDATE state_scopes SET entries=entries-1 WHERE scope=OLD.scope; UPDATE state_chains SET entries=entries-1 WHERE scope=OLD.scope AND chain=OLD.chain;`
		}
		ddl += fmt.Sprintf(`
CREATE TRIGGER IF NOT EXISTS %[1]s_insert AFTER INSERT ON %[1]s BEGIN
 %[2]s INSERT INTO state_epochs VALUES(NEW.epoch,1) ON CONFLICT(epoch) DO UPDATE SET refs=refs+1; END;
CREATE TRIGGER IF NOT EXISTS %[1]s_delete AFTER DELETE ON %[1]s BEGIN
 %[3]s UPDATE state_epochs SET refs=refs-1 WHERE epoch=OLD.epoch; END;
CREATE TRIGGER IF NOT EXISTS %[1]s_epoch AFTER UPDATE OF epoch ON %[1]s WHEN OLD.epoch!=NEW.epoch BEGIN
 UPDATE state_epochs SET refs=refs-1 WHERE epoch=OLD.epoch;
 INSERT INTO state_epochs VALUES(NEW.epoch,1) ON CONFLICT(epoch) DO UPDATE SET refs=refs+1; END;
`, table, insert, remove)
	}
	return ddl
}
