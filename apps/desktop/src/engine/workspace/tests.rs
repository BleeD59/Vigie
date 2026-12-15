use super::{CloneError, CloneFailure, parse_clone_progress, repository_name};

#[test]
fn user_folders_are_never_deleted_nor_overwritten() {
    let dir = std::env::temp_dir().join(format!("vigie-user-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("travail.txt"), "à garder").unwrap();
    assert!(super::remove_clone(&dir).is_err());
    assert!(dir.join("travail.txt").exists());
    let missing = dir.join("absent");
    assert!(!super::is_clone_location(&missing));
    assert!(super::restore_clone("https://github.com/org/depot", &missing).is_err());
    assert!(!missing.exists());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn only_vigie_clones_can_be_updated() {
    let dir = std::env::temp_dir();
    assert!(!super::is_managed_clone(&dir));
    assert!(super::update_clone(&dir).is_err());
}

#[test]
fn clone_progress_is_read_from_git_output() {
    let received =
        parse_clone_progress("Receiving objects:  50% (500/1000), 1.20 MiB | 2.00 MiB/s").unwrap();
    assert_eq!(received.percent, 50);
    assert_eq!(received.step, "Réception des fichiers");
    assert_eq!(received.detail, "1.20 MiB | 2.00 MiB/s");
    let counting = parse_clone_progress("remote: Counting objects: 100% (42/42), done.").unwrap();
    assert_eq!(counting.percent, 6);
    assert_eq!(
        parse_clone_progress("Resolving deltas: 100% (3/3), done.")
            .unwrap()
            .percent,
        100
    );
    assert!(parse_clone_progress("Cloning into 'x'...").is_none());
}

#[test]
fn clone_errors_are_explained() {
    let url = "https://github.com/org/prive";
    let private = CloneError::from_stderr(
        url,
        "fatal: could not read Username for 'https://github.com': terminal prompts disabled\n",
    );
    assert_eq!(private.failure, CloneFailure::Private);
    assert!(private.message.contains("github.com"));
    assert_eq!(
        private.command.as_deref(),
        Some("git clone https://github.com/org/prive")
    );
    assert!(!private.help_steps().is_empty());

    let refused = CloneError::from_stderr(
        url,
        "remote: Invalid username or token.\nfatal: Authentication failed for 'https://github.com/org/prive/'\n",
    );
    assert_eq!(refused.failure, CloneFailure::BadCredentials);
    assert_eq!(refused.help_steps().len(), 4);

    let missing = CloneError::from_stderr(
        url,
        "remote: Repository not found.\nfatal: repository 'https://github.com/org/prive/' not found\n",
    );
    assert_eq!(missing.failure, CloneFailure::NoAccess);

    let offline = CloneError::from_stderr(
        url,
        "fatal: unable to access 'https://github.com/org/prive/': Could not resolve host: github.com\n",
    );
    assert_eq!(offline.failure, CloneFailure::Network);
    assert!(offline.command.is_none());

    let odd = CloneError::from_stderr(url, "fatal: something unexpected\n");
    assert_eq!(odd.failure, CloneFailure::Other);
    assert_eq!(odd.detail.as_deref(), Some("something unexpected"));
}

#[test]
fn repository_name_from_https_urls() {
    assert_eq!(
        repository_name("https://github.com/async-herald/vigie-engine").as_deref(),
        Some("vigie-engine")
    );
    assert_eq!(
        repository_name("https://gitlab.com/groupe/sous/projet.git/").as_deref(),
        Some("projet")
    );
    assert_eq!(repository_name("git@github.com:org/depot.git"), None);
    assert_eq!(repository_name("http://github.com/org/depot"), None);
    assert_eq!(repository_name("https://github.com/org"), None);
    assert_eq!(
        repository_name("https://user:pass@github.com/org/depot"),
        None
    );
    assert_eq!(repository_name("https://github.com/org/.."), None);
}
