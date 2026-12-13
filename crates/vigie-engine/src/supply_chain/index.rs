//! Index local des noms de paquets publiés (npm, PyPI, crates.io) et des
//! paquets populaires, pour le slopsquatting et le typosquatting hors ligne.
//!
//! Schéma : `meta(key, value)`, `names(ecosystem, name)` (noms normalisés),
//! `popular(ecosystem, name, rank)`, `latest(ecosystem, name, version)`
//! (dernière version stable publiée, non retirée). Les index construits avant
//! la table `latest` restent lisibles : ils ne couvrent alors aucun écosystème
//! pour les dernières versions (clé `latest_ecosystems` absente).

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::path::Path;

use rusqlite::{Connection, OpenFlags, OptionalExtension, params};

use crate::sca::osv::normalized_name;

pub const FORMAT: u32 = 1;

/// Index ouvert en lecture seule.
pub struct PackageIndex {
    conn: Connection,
    /// Paquets populaires par écosystème (chargés une fois).
    popular: HashMap<String, Vec<String>>,
    ecosystems: Vec<String>,
    /// Écosystèmes dont la dernière version de chaque paquet est connue.
    latest_ecosystems: Vec<String>,
}

/// Liste JSON rangée dans la table `meta` (vide si la clé est absente ; une
/// erreur de lecture est journalisée).
fn meta_list(conn: &Connection, key: &str) -> Vec<String> {
    let value = conn
        .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| {
            r.get::<_, String>(0)
        })
        .optional();
    crate::util::warn_err(value, "index de paquets : métadonnée illisible")
        .flatten()
        .map(|v| crate::util::json_or_warn(&v, "index de paquets : liste"))
        .unwrap_or_default()
}

impl PackageIndex {
    pub fn open(path: &Path) -> Result<Self, String> {
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| format!("index de paquets illisible : {e}"))?;
        let format: String = conn
            .query_row("SELECT value FROM meta WHERE key = 'format'", [], |r| {
                r.get(0)
            })
            .map_err(|e| format!("index de paquets invalide : {e}"))?;
        if format != FORMAT.to_string() {
            return Err(format!("format d'index {format} non pris en charge"));
        }
        let ecosystems = meta_list(&conn, "ecosystems");
        let latest_ecosystems = meta_list(&conn, "latest_ecosystems");
        let mut popular: HashMap<String, Vec<String>> = HashMap::new();
        {
            let mut stmt = conn
                .prepare("SELECT ecosystem, name FROM popular ORDER BY rank")
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                .map_err(|e| e.to_string())?;
            for row in rows {
                let (eco, name) = row.map_err(|e| e.to_string())?;
                popular.entry(eco).or_default().push(name);
            }
        }
        Ok(Self {
            conn,
            popular,
            ecosystems,
            latest_ecosystems,
        })
    }

    /// La dernière version publiée des paquets de `ecosystem` est connue.
    pub fn latest_covers(&self, ecosystem: &str) -> bool {
        self.latest_ecosystems.iter().any(|e| e == ecosystem)
    }

    /// Dernière version stable publiée (non retirée) de `name`.
    pub fn latest(&self, ecosystem: &str, name: &str) -> Result<Option<String>, String> {
        if !self.latest_covers(ecosystem) {
            return Ok(None);
        }
        self.conn
            .query_row(
                "SELECT version FROM latest WHERE ecosystem = ?1 AND name = ?2",
                params![ecosystem, normalized_name(ecosystem, name)],
                |r| r.get::<_, String>(0),
            )
            .map(Some)
            .or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                e => Err(e.to_string()),
            })
    }

    pub fn covers(&self, ecosystem: &str) -> bool {
        self.ecosystems.iter().any(|e| e == ecosystem)
    }

    pub fn exists(&self, ecosystem: &str, name: &str) -> Result<bool, String> {
        self.conn
            .query_row(
                "SELECT 1 FROM names WHERE ecosystem = ?1 AND name = ?2",
                params![ecosystem, normalized_name(ecosystem, name)],
                |_| Ok(()),
            )
            .map(|()| true)
            .or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(false),
                e => Err(e.to_string()),
            })
    }

    pub fn popular(&self, ecosystem: &str) -> &[String] {
        self.popular.get(ecosystem).map_or(&[], Vec::as_slice)
    }
}

/// Construction de l'index à partir de listes texte (un nom par ligne).
pub struct IndexBuilder {
    conn: Connection,
    ecosystems: Vec<String>,
    latest_ecosystems: Vec<String>,
}

impl IndexBuilder {
    pub fn create(path: &Path) -> Result<Self, String> {
        if path.exists() {
            std::fs::remove_file(path).map_err(|e| e.to_string())?;
        }
        let conn = Connection::open(path).map_err(|e| e.to_string())?;
        conn.execute_batch(
            "PRAGMA journal_mode = OFF; PRAGMA synchronous = OFF;
             CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE names(ecosystem TEXT NOT NULL, name TEXT NOT NULL, PRIMARY KEY \
                 (ecosystem, name)) WITHOUT ROWID;
             CREATE TABLE popular(ecosystem TEXT NOT NULL, name TEXT NOT NULL, rank INTEGER NOT NULL);
             CREATE TABLE latest(ecosystem TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT \
                 NULL, PRIMARY KEY (ecosystem, name)) WITHOUT ROWID;
             BEGIN;",
        )
        .map_err(|e| e.to_string())?;
        Ok(Self {
            conn,
            ecosystems: Vec::new(),
            latest_ecosystems: Vec::new(),
        })
    }

    fn lines(path: &Path) -> Result<impl Iterator<Item = String>, String> {
        let file =
            std::fs::File::open(path).map_err(|e| format!("{} illisible : {e}", path.display()))?;
        Ok(BufReader::new(file)
            .lines()
            .map_while(Result::ok)
            .map(|l| l.trim().to_owned())
            .filter(|l| !l.is_empty() && !l.starts_with('#')))
    }

    /// Ajoute tous les noms publiés d'un écosystème. Rend leur nombre.
    pub fn add_names(&mut self, ecosystem: &str, list: &Path) -> Result<usize, String> {
        let mut stmt = self
            .conn
            .prepare_cached("INSERT OR IGNORE INTO names(ecosystem, name) VALUES (?1, ?2)")
            .map_err(|e| e.to_string())?;
        let mut count = 0;
        for name in Self::lines(list)? {
            stmt.execute(params![ecosystem, normalized_name(ecosystem, &name)])
                .map_err(|e| e.to_string())?;
            count += 1;
        }
        if !self.ecosystems.iter().any(|e| e == ecosystem) {
            self.ecosystems.push(ecosystem.to_owned());
        }
        Ok(count)
    }

    /// Ajoute les paquets populaires (du plus au moins populaire), limités à
    /// `limit`.
    pub fn add_popular(
        &mut self,
        ecosystem: &str,
        list: &Path,
        limit: usize,
    ) -> Result<usize, String> {
        let mut stmt = self
            .conn
            .prepare_cached("INSERT INTO popular(ecosystem, name, rank) VALUES (?1, ?2, ?3)")
            .map_err(|e| e.to_string())?;
        let mut count = 0;
        for (rank, name) in Self::lines(list)?.take(limit).enumerate() {
            stmt.execute(params![
                ecosystem,
                normalized_name(ecosystem, &name),
                rank as i64
            ])
            .map_err(|e| e.to_string())?;
            count += 1;
        }
        Ok(count)
    }

    /// Ajoute la dernière version de chaque paquet : lignes `nom<TAB>version`.
    /// Rend leur nombre.
    pub fn add_latest(&mut self, ecosystem: &str, list: &Path) -> Result<usize, String> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "INSERT OR REPLACE INTO latest(ecosystem, name, version) VALUES (?1, ?2, ?3)",
            )
            .map_err(|e| e.to_string())?;
        let mut count = 0;
        for line in Self::lines(list)? {
            let Some((name, version)) = line.split_once('\t') else {
                return Err(format!(
                    "{} : ligne sans tabulation « {line} »",
                    list.display()
                ));
            };
            stmt.execute(params![
                ecosystem,
                normalized_name(ecosystem, name.trim()),
                version.trim()
            ])
            .map_err(|e| e.to_string())?;
            count += 1;
        }
        if !self.latest_ecosystems.iter().any(|e| e == ecosystem) {
            self.latest_ecosystems.push(ecosystem.to_owned());
        }
        Ok(count)
    }

    pub fn finish(self, built_at: u64) -> Result<Vec<String>, String> {
        let ecosystems = serde_json::to_string(&self.ecosystems).map_err(|e| e.to_string())?;
        let latest = serde_json::to_string(&self.latest_ecosystems).map_err(|e| e.to_string())?;
        for (key, value) in [
            ("format", FORMAT.to_string()),
            ("built_at", built_at.to_string()),
            ("ecosystems", ecosystems),
            ("latest_ecosystems", latest),
        ] {
            self.conn
                .execute(
                    "INSERT INTO meta(key, value) VALUES (?1, ?2)",
                    params![key, value],
                )
                .map_err(|e| e.to_string())?;
        }
        self.conn
            .execute_batch("CREATE INDEX popular_eco ON popular(ecosystem, rank); COMMIT; VACUUM;")
            .map_err(|e| e.to_string())?;
        Ok(self.ecosystems)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Index de test : `names` et `popular` par écosystème.
    pub fn build(dir: &Path, data: &[(&str, &[&str], &[&str])]) -> std::path::PathBuf {
        std::fs::create_dir_all(dir).unwrap();
        let path = dir.join("packages.sqlite");
        let mut b = IndexBuilder::create(&path).unwrap();
        for (eco, names, popular) in data {
            let n = dir.join(format!("{eco}-names.txt"));
            std::fs::write(&n, names.join("\n")).unwrap();
            b.add_names(eco, &n).unwrap();
            let p = dir.join(format!("{eco}-popular.txt"));
            std::fs::write(&p, popular.join("\n")).unwrap();
            b.add_popular(eco, &p, 10_000).unwrap();
        }
        b.finish(1).unwrap();
        path
    }

    #[test]
    fn index_round_trip_with_normalized_names() {
        let dir = std::env::temp_dir().join(format!("vigie-pkgidx-{}", std::process::id()));
        let path = build(
            &dir,
            &[
                ("npm", &["lodash", "express"], &["lodash"]),
                ("PyPI", &["Django", "python-dateutil"], &["django"]),
            ],
        );
        let idx = PackageIndex::open(&path).unwrap();
        assert!(idx.covers("npm") && idx.covers("PyPI") && !idx.covers("Go"));
        assert!(idx.exists("npm", "lodash").unwrap());
        assert!(!idx.exists("npm", "lodahs").unwrap());
        assert!(idx.exists("PyPI", "django").unwrap());
        assert!(idx.exists("PyPI", "python_dateutil").unwrap());
        assert_eq!(idx.popular("npm"), ["lodash"]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn latest_versions_are_stored_and_old_indexes_cover_nothing() {
        let dir = std::env::temp_dir().join(format!("vigie-pkglatest-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("packages.sqlite");
        let mut b = IndexBuilder::create(&path).unwrap();
        let latest = dir.join("crates-latest.tsv");
        std::fs::write(&latest, "serde\t1.0.228\nTokio\t1.48.0\n").unwrap();
        assert_eq!(b.add_latest("crates.io", &latest).unwrap(), 2);
        b.finish(1).unwrap();
        let idx = PackageIndex::open(&path).unwrap();
        assert!(idx.latest_covers("crates.io") && !idx.latest_covers("npm"));
        assert_eq!(
            idx.latest("crates.io", "serde").unwrap().as_deref(),
            Some("1.0.228")
        );
        assert_eq!(idx.latest("crates.io", "absent").unwrap(), None);
        assert_eq!(idx.latest("npm", "serde").unwrap(), None);

        // Index d'avant la table `latest` : lisible, ne couvre rien.
        let old = build(&dir.join("old"), &[("npm", &["lodash"], &[])]);
        let conn = Connection::open(&old).unwrap();
        conn.execute_batch("DELETE FROM meta WHERE key = 'latest_ecosystems'; DROP TABLE latest;")
            .unwrap();
        drop(conn);
        let idx = PackageIndex::open(&old).unwrap();
        assert!(!idx.latest_covers("crates.io"));
        assert_eq!(idx.latest("crates.io", "serde").unwrap(), None);
        std::fs::remove_dir_all(&dir).ok();
    }
}
