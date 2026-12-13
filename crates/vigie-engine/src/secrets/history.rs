//! Secrets dans **tout l'historique git** (toutes les branches et étiquettes),
//! lu en local avec gitoxide (`gix`), sans exécuter git ni modifier le dépôt.
//!
//! Parcours : chaque commit accessible depuis une référence ; les arbres et
//! les blobs déjà vus (même identifiant) ne sont lus qu'une fois, ce qui rend
//! le coût proportionnel au nombre de versions distinctes des fichiers.

use std::collections::HashSet;
use std::path::Path;
use std::time::{Duration, Instant};

use super::{Found, scan_text};

/// Limites du parcours (un dépôt énorme ne doit pas bloquer l'analyse).
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_blob_bytes: u64,
    pub budget: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_blob_bytes: 2 * 1024 * 1024,
            budget: Duration::from_secs(120),
        }
    }
}

/// Un secret trouvé dans un commit.
#[derive(Clone, Debug)]
pub struct HistoryFound {
    pub found: Found,
    pub path: String,
    /// Identifiant court du commit où le blob a été trouvé.
    pub commit: String,
}

/// Résultat du parcours.
#[derive(Debug, Default)]
pub struct HistoryScan {
    pub findings: Vec<HistoryFound>,
    pub commits: usize,
    pub blobs: usize,
    /// Parcours incomplet : raison (budget, clone superficiel…).
    pub partial: Option<String>,
}

/// Commits de départ du parcours : toutes les références et HEAD.
fn tips(repo: &gix::Repository) -> Result<Vec<gix::ObjectId>, String> {
    let mut tips = Vec::new();
    let references = repo.references().map_err(|e| e.to_string())?;
    for mut reference in references.all().map_err(|e| e.to_string())?.flatten() {
        if let Ok(id) = reference.peel_to_id()
            && let Ok(object) = repo.find_object(id)
            && let Ok(commit) = object.peel_to_commit()
        {
            tips.push(commit.id);
        }
    }
    if let Ok(head) = repo.head_id() {
        tips.push(head.detach());
    }
    tips.sort();
    tips.dedup();
    Ok(tips)
}

/// Parcours des arbres et blobs, chaque objet n'étant lu qu'une fois.
struct Walker<'r> {
    repo: &'r gix::Repository,
    limits: Limits,
    seen_trees: HashSet<gix::ObjectId>,
    seen_blobs: HashSet<gix::ObjectId>,
}

impl Walker<'_> {
    /// Arbre d'un commit : blobs nouveaux, examinés.
    fn commit_tree(&mut self, tree_id: gix::ObjectId, commit: &str, out: &mut HistoryScan) {
        let mut stack = vec![(tree_id, String::new())];
        while let Some((tree_id, prefix)) = stack.pop() {
            if !self.seen_trees.insert(tree_id) {
                continue;
            }
            let Ok(object) = self.repo.find_object(tree_id) else {
                continue;
            };
            let Ok(tree) = object.try_into_tree() else {
                continue;
            };
            let Ok(decoded) = tree.decode() else { continue };
            for entry in &decoded.entries {
                let name = entry.filename.to_string();
                let path = if prefix.is_empty() {
                    name
                } else {
                    format!("{prefix}/{name}")
                };
                let oid = entry.oid.to_owned();
                if entry.mode.is_tree() {
                    stack.push((oid, path));
                } else if entry.mode.is_blob() && self.seen_blobs.insert(oid) {
                    self.blob(oid, path, commit, out);
                }
            }
        }
    }

    /// Blob texte de taille raisonnable : secrets qu'il contient.
    fn blob(&self, oid: gix::ObjectId, path: String, commit: &str, out: &mut HistoryScan) {
        if !wanted_in_history(&path) {
            return;
        }
        let Ok(header) = self.repo.find_header(oid) else {
            return;
        };
        if header.size() > self.limits.max_blob_bytes {
            return;
        }
        let Ok(blob) = self.repo.find_object(oid) else {
            return;
        };
        out.blobs += 1;
        if blob.data.iter().take(8_192).any(|&b| b == 0) {
            return;
        }
        let text = String::from_utf8_lossy(&blob.data);
        for found in scan_text(&text) {
            out.findings.push(HistoryFound {
                found,
                path: path.clone(),
                commit: commit.to_owned(),
            });
        }
    }
}

/// Parcourt l'historique du dépôt git contenant `root`. `Err` si ce n'est
/// pas un dépôt lisible.
pub fn scan(root: &Path, limits: Limits) -> Result<HistoryScan, String> {
    let repo = gix::open(root).map_err(|e| format!("pas un dépôt git lisible ({e})"))?;
    let started = Instant::now();
    let mut out = HistoryScan::default();
    if repo.is_shallow().unwrap_or(false) {
        out.partial = Some("clone superficiel : historique incomplet".to_owned());
    }
    let tips = tips(&repo)?;
    if tips.is_empty() {
        return Ok(out);
    }

    let walk = repo
        .rev_walk(tips)
        .all()
        .map_err(|e| format!("parcours de l'historique impossible : {e}"))?;
    let mut walker = Walker {
        repo: &repo,
        limits,
        seen_trees: HashSet::new(),
        seen_blobs: HashSet::new(),
    };
    for info in walk {
        if started.elapsed() > limits.budget {
            out.partial = Some(format!(
                "budget de {} s dépassé après {} commits",
                limits.budget.as_secs(),
                out.commits
            ));
            break;
        }
        let Ok(info) = info else { continue };
        out.commits += 1;
        let Ok(commit) = repo.find_commit(info.id) else {
            continue;
        };
        let Ok(tree_id) = commit.tree_id() else {
            continue;
        };
        let short = info.id.to_hex_with_len(7).to_string();
        walker.commit_tree(tree_id.detach(), &short, &mut out);
    }
    Ok(out)
}

fn wanted_in_history(path: &str) -> bool {
    !path
        .split('/')
        .any(|seg| seg == "node_modules" || seg == "vendor")
        && super::wanted(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn git(dir: &Path, args: &[&str]) -> bool {
        Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@t")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@t")
            .status()
            .is_ok_and(|s| s.success())
    }

    #[test]
    fn secret_removed_from_the_code_is_still_found_in_history() {
        let dir = std::env::temp_dir().join(format!("vigie-history-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        if !git(&dir, &["init", "-q"]) {
            eprintln!("git absent : test ignoré");
            return;
        }
        let key = ["AKIA", "Z7QW4ERT9YUI3OPL"].concat();
        std::fs::write(dir.join("config.js"), format!("const k = '{key}';\n")).unwrap();
        assert!(git(&dir, &["add", "."]));
        assert!(git(&dir, &["commit", "-qm", "ajout"]));
        std::fs::write(dir.join("config.js"), "const k = process.env.KEY;\n").unwrap();
        assert!(git(&dir, &["commit", "-qam", "retrait"]));

        let scan = scan(&dir, Limits::default()).unwrap();
        assert_eq!(scan.commits, 2);
        assert!(scan.partial.is_none());
        assert_eq!(scan.findings.len(), 1, "{:?}", scan.findings);
        assert_eq!(scan.findings[0].path, "config.js");
        assert_eq!(scan.findings[0].found.detector, "aws-access-key");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn not_a_repository_is_an_error() {
        let dir = std::env::temp_dir().join(format!("vigie-nogit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(scan(&dir, Limits::default()).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }
}
