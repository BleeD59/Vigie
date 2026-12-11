# vulnerable-app — dépôt de test volontairement vulnérable

**Ne jamais déployer.** Chaque fichier contient au moins une faille connue,
détectée par un contrôle de Vigie ; `crates/vigie-cli/tests/fixture.rs`
garantit leur détection. Les secrets sont factices.

| Contrôle | Fichier | Faille |
|---|---|---|
| SCA (base OSV locale) | `web/package-lock.json` | `lodash` 4.17.15 transitive (CVE-2020-8203) |
| SCA (manifeste seul) | `api/requirements.txt` | `jinja2==2.10` (CVE-2019-10906) |
| Lockfile illisible | `api/Pipfile.lock` | JSON invalide → contrôle signalé « partiel » |
