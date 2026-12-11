# vulnerable-app — dépôt de test volontairement vulnérable

**Ne jamais déployer.** Chaque fichier contient au moins une faille connue,
détectée par un contrôle de Vigie ; `crates/vigie-cli/tests/fixture.rs`
garantit leur détection. Les secrets sont factices.

| Contrôle | Fichier | Faille |
|---|---|---|
| SCA (base OSV locale) | `web/package-lock.json` | `lodash` 4.17.15 transitive (CVE-2020-8203) |
| SCA (manifeste seul) | `api/requirements.txt` | `jinja2==2.10` (CVE-2019-10906) |
| Lockfile illisible | `api/Pipfile.lock` | JSON invalide → contrôle signalé « partiel » |
| Slopsquatting | `web/package.json` | `react-supabase-auth-helpers-pro` : paquet inexistant (hallucination) |
| Typosquatting | `web/package.json` | `loadsh` ≈ `lodash` |
| Script d'installation | `web/package.json` | `postinstall` |
| Dépendance git/URL | `web/package.json` | `left-pad` tiré de `github:` |
| Supabase sans RLS | `supabase/migrations/…_init.sql` | `public.invoices` sans RLS |
| Supabase politique ouverte | `supabase/migrations/…_init.sql` | `with check (true)` pour `anon` |
| Firebase règles ouvertes | `firestore.rules` | `allow read, write: if true` |
| service_role côté client | `web/src/Answer.jsx` | `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` |
| XSS (HTML brut) | `web/src/Answer.jsx` | `dangerouslySetInnerHTML` |
| Autorisation côté client | `web/src/Answer.jsx` | `localStorage.getItem('isAdmin')` |
| Fail-open (A10:2025) | `web/src/auth.js` | `catch (e) { next(); }` |
| JWT non vérifié | `web/src/auth.js` | `jwt.decode()` |
| Secrets (fichiers, MCP, build, historique) | ajoutés par le test dans une copie temporaire | jetons factices assemblés à l'exécution (rien de sensible versionné) |
