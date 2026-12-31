use crate::error::{Error, Res};
use rusqlite::{Connection, OptionalExtension, Params, Row};
use std::path::Path;

// Each entry runs once, in order, inside a transaction. PRAGMA user_version
// records how far a database has got. Never edit a released migration; add a new one.
// 1 and 2 are byte-for-byte the Node panel's, so its databases open unchanged.
const MIGRATIONS: [&str; 17] =
    [include_str!("../migrations/001.sql"), include_str!("../migrations/002.sql"), include_str!("../migrations/003.sql"), include_str!("../migrations/004.sql"), include_str!("../migrations/005.sql"), include_str!("../migrations/006.sql"), include_str!("../migrations/007.sql"), include_str!("../migrations/008.sql"), include_str!("../migrations/009.sql"), include_str!("../migrations/010.sql"), include_str!("../migrations/011.sql"), include_str!("../migrations/012.sql"), include_str!("../migrations/013.sql"), include_str!("../migrations/014.sql"), include_str!("../migrations/015.sql"), include_str!("../migrations/016.sql"), include_str!("../migrations/017.sql")];

pub fn schema_version() -> usize {
    MIGRATIONS.len()
}

pub fn open(file: &Path) -> Res<Connection> {
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let db = Connection::open(file)?;
    db.execute_batch("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA secure_delete = ON;")?;
    db.busy_timeout(std::time::Duration::from_secs(5))?;
    migrate(&db)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600));
    }
    Ok(db)
}

fn migrate(db: &Connection) -> Res<()> {
    let current: usize = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if current > MIGRATIONS.len() {
        return Err(Error::Internal(format!("database is at version {current}, this build only knows {}", MIGRATIONS.len())));
    }
    for (i, sql) in MIGRATIONS.iter().enumerate().skip(current) {
        db.execute_batch(&format!("BEGIN IMMEDIATE;\n{sql}\nPRAGMA user_version = {};\nCOMMIT;", i + 1)).map_err(|e| {
            let _ = db.execute_batch("ROLLBACK");
            Error::Internal(format!("migration {} failed: {e}", i + 1))
        })?;
    }
    Ok(())
}

pub fn one<T>(db: &Connection, sql: &str, params: impl Params, map: impl FnOnce(&Row) -> rusqlite::Result<T>) -> Res<Option<T>> {
    Ok(db.query_row(sql, params, map).optional()?)
}

pub fn all<T>(db: &Connection, sql: &str, params: impl Params, map: impl FnMut(&Row) -> rusqlite::Result<T>) -> Res<Vec<T>> {
    let mut stmt = db.prepare(sql)?;
    let rows = stmt.query_map(params, map)?.collect::<rusqlite::Result<Vec<T>>>()?;
    Ok(rows)
}

/// For `SELECT COUNT(*)` and other single-integer queries.
pub fn count(db: &Connection, sql: &str, params: impl Params) -> Res<i64> {
    Ok(db.query_row(sql, params, |r| r.get(0))?)
}

pub fn exists(db: &Connection, sql: &str, params: impl Params) -> Res<bool> {
    Ok(one(db, sql, params, |_| Ok(()))?.is_some())
}

/// Runs a statement and returns the number of rows it changed.
pub fn exec(db: &Connection, sql: &str, params: impl Params) -> Res<usize> {
    Ok(db.execute(sql, params)?)
}
