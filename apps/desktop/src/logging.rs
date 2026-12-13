//! Journal de l'app : `vigie.log` dans le dossier de données.
//!
//! Sous Windows, l'app finale n'a pas de console : un message écrit sur la
//! sortie d'erreur serait perdu. Les erreurs non bloquantes (base locale,
//! règles, exports…) passent donc par la façade `log` et finissent dans ce
//! fichier, que l'utilisateur peut joindre à un signalement. Aucun envoi
//! réseau ; le fichier est remis à zéro au-delà de 1 Mio (une copie
//! `vigie.log.1` est gardée).

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

use log::{Level, LevelFilter, Log, Metadata, Record};

/// Taille au-delà de laquelle le journal est archivé en `vigie.log.1`.
const MAX_BYTES: u64 = 1024 * 1024;

struct FileLogger {
    file: Mutex<Option<File>>,
}

impl Log for FileLogger {
    /// Messages de Vigie jusqu'au niveau info ; bibliothèques (GPUI…) à
    /// partir de l'avertissement seulement.
    fn enabled(&self, metadata: &Metadata) -> bool {
        let max = if metadata.target().starts_with("vigie") {
            Level::Info
        } else {
            Level::Warn
        };
        metadata.level() <= max
    }

    fn log(&self, record: &Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let line = format!(
            "{} {:<5} [{}] {}\n",
            vigie_engine::util::date::rfc3339(vigie_engine::util::date::unix_now()),
            record.level(),
            record.target(),
            record.args()
        );
        if cfg!(debug_assertions) {
            let _ = std::io::stderr().write_all(line.as_bytes());
        }
        if let Ok(mut guard) = self.file.lock()
            && let Some(file) = guard.as_mut()
        {
            let _ = file.write_all(line.as_bytes());
        }
    }

    fn flush(&self) {
        if let Ok(mut guard) = self.file.lock()
            && let Some(file) = guard.as_mut()
        {
            let _ = file.flush();
        }
    }
}

/// Valeur d'un résultat faillible dont l'échec n'est pas bloquant : l'erreur
/// est journalisée avec son contexte, puis la valeur par défaut est rendue.
pub trait OrLog<T> {
    fn or_log(self, context: &str) -> T;
}

impl<T: Default, E: std::fmt::Display> OrLog<T> for Result<T, E> {
    fn or_log(self, context: &str) -> T {
        self.unwrap_or_else(|err| {
            log::warn!("{context} : {err}");
            T::default()
        })
    }
}

/// Chemin du journal (`None` sans dossier de données).
pub fn log_path() -> Option<PathBuf> {
    crate::paths::data_dir().map(|dir| dir.join("vigie.log"))
}

/// Installe le journal. Sans dossier de données accessible, les messages ne
/// vont que sur la sortie d'erreur (builds de développement).
pub fn init() {
    let file = log_path().and_then(|path| {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).ok()?;
        }
        if fs::metadata(&path).is_ok_and(|meta| meta.len() > MAX_BYTES) {
            let _ = fs::rename(&path, path.with_extension("log.1"));
        }
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .ok()
    });
    let logger = Box::new(FileLogger {
        file: Mutex::new(file),
    });
    if log::set_boxed_logger(logger).is_ok() {
        log::set_max_level(LevelFilter::Info);
    }
}
