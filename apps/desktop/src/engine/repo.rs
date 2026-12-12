//! Instantané d'un dépôt Git pour l'onglet Versioning : branche, distant,
//! changements en cours, avance/retard sur le distant et derniers commits,
//! chacun évalué par les règles `commit:` du moteur.
//!
//! Lecture seule : uniquement `rev-parse`, `remote get-url`, `status`,
//! `rev-list` et `log`. Rien n'est modifié, rien n'est envoyé.

use std::path::Path;

use vigie_engine::config::Config;

use super::workspace::git;

/// Nombre de commits lus et affichés.
pub const COMMIT_COUNT: usize = 20;

/// Un commit récent et les règles qu'il enfreint.
#[derive(Clone, Debug, PartialEq)]
pub struct Commit {
    pub hash: String,
    pub subject: String,
    pub author: String,
    /// Date du commit (secondes Unix).
    pub time: u64,
    /// Messages des règles `commit:` en échec (vide : commit conforme).
    pub flags: Vec<String>,
}

/// État du dépôt au moment de la lecture.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RepoSnapshot {
    /// `None` : HEAD détachée ou dépôt sans commit.
    pub branch: Option<String>,
    /// Messages des règles `branch:` en échec pour la branche courante.
    pub branch_flags: Vec<String>,
    /// Adresse du distant `origin`, sans identifiants (`hôte/org/dépôt`).
    pub remote: Option<String>,
    /// Fichiers suivis modifiés (indexés ou non).
    pub changed: usize,
    /// Fichiers non suivis.
    pub untracked: usize,
    /// Commits en avance / en retard sur la branche distante suivie
    /// (`None` : pas de branche distante suivie).
    pub ahead: Option<u32>,
    pub behind: Option<u32>,
    pub commits: Vec<Commit>,
}

/// Lit le dépôt `dir`. `None` si ce n'est pas un dépôt Git (ou Git absent).
pub fn snapshot(dir: &Path) -> Option<RepoSnapshot> {
    let run = |args: &[&str]| -> Option<String> {
        let out = git().arg("-C").arg(dir).args(args).output().ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim_end().to_owned())
    };

    // Pas un dépôt : on s'arrête là.
    run(&["rev-parse", "--is-inside-work-tree"]).filter(|out| out.trim() == "true")?;

    // vigie.toml, sinon les réglages gardés dans l'app.
    let config = super::settings::config(dir);
    let mut snap = RepoSnapshot {
        branch: run(&["rev-parse", "--abbrev-ref", "HEAD"])
            .map(|b| b.trim().to_owned())
            .filter(|b| !b.is_empty() && b != "HEAD"),
        remote: run(&["remote", "get-url", "origin"]).and_then(|url| clean_remote(url.trim())),
        ..Default::default()
    };
    if let Some(branch) = &snap.branch {
        snap.branch_flags = rule_messages(None, Some(branch), &config);
    }

    if let Some(status) = run(&["status", "--porcelain=v1"]) {
        for line in status.lines().filter(|l| !l.is_empty()) {
            if line.starts_with("??") {
                snap.untracked += 1;
            } else {
                snap.changed += 1;
            }
        }
    }

    // « retard<TAB>avance » par rapport à la branche distante suivie.
    if let Some(counts) = run(&["rev-list", "--left-right", "--count", "@{upstream}...HEAD"]) {
        let mut parts = counts.split_whitespace().map(|n| n.parse::<u32>().ok());
        if let (Some(Some(behind)), Some(Some(ahead))) = (parts.next(), parts.next()) {
            snap.behind = Some(behind);
            snap.ahead = Some(ahead);
        }
    }

    // Séparateur d'unité ASCII (0x1f) : ne peut pas figurer dans un message.
    let count = COMMIT_COUNT.to_string();
    if let Some(log) = run(&["log", "-n", &count, "--format=%h%x1f%ct%x1f%an%x1f%s"]) {
        snap.commits = log
            .lines()
            .filter_map(|line| parse_commit(line, &config))
            .collect();
    }
    Some(snap)
}

fn parse_commit(line: &str, config: &Config) -> Option<Commit> {
    let mut fields = line.splitn(4, '\u{1f}');
    let hash = fields.next()?.to_owned();
    let time = fields.next()?.parse().unwrap_or(0);
    let author = fields.next()?.to_owned();
    let subject = fields.next().unwrap_or("").to_owned();
    let flags = rule_messages(Some(&subject), None, config);
    Some(Commit {
        hash,
        subject,
        author,
        time,
        flags,
    })
}

/// Messages des règles de contexte (`commit:` / `branch:`) en échec,
/// sans doublon.
fn rule_messages(commit: Option<&str>, branch: Option<&str>, config: &Config) -> Vec<String> {
    let mut messages: Vec<String> = vigie_engine::rules::run_context(None, branch, commit, config)
        .into_iter()
        .map(|issue| issue.message)
        .collect();
    messages.dedup();
    messages
}

/// Adresse du distant sans identifiants ni protocole : `github.com/org/depot`.
/// Couvre `https://user:token@hôte/…`, `ssh://git@hôte/…` et `git@hôte:org/…`.
pub fn clean_remote(url: &str) -> Option<String> {
    let url = url.trim();
    if url.is_empty() {
        return None;
    }
    let without_scheme = url.split_once("://").map_or(url, |(_, rest)| rest);
    // Identifiants éventuels avant `@` (jamais affichés).
    let host_part = without_scheme
        .rsplit_once('@')
        .map_or(without_scheme, |(_, rest)| rest);
    // Forme scp `hôte:org/dépôt` → `hôte/org/dépôt`.
    let normalized = match host_part.split_once(':') {
        Some((host, path)) if !path.starts_with(|c: char| c.is_ascii_digit()) => {
            format!("{host}/{path}")
        }
        // `hôte:port/chemin` : on retire le port.
        Some((host, rest)) => {
            let path = rest.split_once('/').map_or("", |(_, p)| p);
            format!("{host}/{path}")
        }
        None => host_part.to_owned(),
    };
    let cleaned = normalized
        .trim_end_matches('/')
        .trim_end_matches(".git")
        .to_owned();
    (!cleaned.is_empty()).then_some(cleaned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn remote_never_shows_credentials() {
        // Jeton factice assemblé à l'exécution : pas de faux secret en clair
        // dans les sources (le détecteur de secrets de Vigie le signalerait).
        let with_token = format!("https://user:{}@github.com/org/repo.git", "ghp_".repeat(2));
        assert_eq!(
            clean_remote(&with_token).as_deref(),
            Some("github.com/org/repo")
        );
        assert_eq!(
            clean_remote("git@github.com:org/repo.git").as_deref(),
            Some("github.com/org/repo")
        );
        assert_eq!(
            clean_remote("ssh://git@gitlab.com:2222/team/app.git").as_deref(),
            Some("gitlab.com/team/app")
        );
        assert_eq!(
            clean_remote("https://gitlab.com/team/app").as_deref(),
            Some("gitlab.com/team/app")
        );
        assert_eq!(clean_remote("  ").as_deref(), None);
    }

    fn git_in(dir: &Path, args: &[&str]) {
        let ok = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .status()
            .is_ok_and(|s| s.success());
        assert!(ok, "git {args:?}");
    }

    #[test]
    fn reads_branch_changes_and_commits() {
        let dir = std::env::temp_dir().join(format!("vigie-repo-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        git_in(&dir, &["init", "-q", "-b", "main"]);
        std::fs::write(dir.join("a.txt"), "a").unwrap();
        git_in(&dir, &["add", "a.txt"]);
        git_in(&dir, &["commit", "-q", "-m", "Ajoute le premier fichier"]);
        std::fs::write(dir.join("a.txt"), "b").unwrap();
        std::fs::write(dir.join("new.txt"), "n").unwrap();

        let snap = snapshot(&dir).expect("dépôt");
        assert_eq!(snap.branch.as_deref(), Some("main"));
        assert_eq!(snap.changed, 1);
        assert_eq!(snap.untracked, 1);
        assert_eq!(snap.ahead, None); // pas de distant suivi
        assert_eq!(snap.commits.len(), 1);
        assert_eq!(snap.commits[0].subject, "Ajoute le premier fichier");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn not_a_repository() {
        let dir = std::env::temp_dir().join(format!("vigie-not-repo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Le dossier temporaire peut être dans un dépôt parent : on borne la recherche.
        let isolated = Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(["rev-parse", "--is-inside-work-tree"])
            .output()
            .map(|o| !o.status.success())
            .unwrap_or(true);
        if isolated {
            assert!(snapshot(&dir).is_none());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
