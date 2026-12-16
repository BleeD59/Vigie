# Contribuer

Merci de contribuer à Vigie ! Le moyen le plus utile de contribuer : **ajouter
des règles** `.vigie`.

## Ajouter une règle

1. Crée un fichier dans `crates/vigie-engine/rules/<catégorie>/<id>.vigie`.
   Catégories : `security`, `architecture`, `codesmell`, `reliability`,
   `performance`, `testing`, `pro-pattern`, `git`, `php`.
2. Décris la **forme** du code à détecter et affine avec des conditions `when` /
   `where`. La grammaire complète est dans
   [`crates/vigie-engine/src/dsl/README.md`](crates/vigie-engine/src/dsl/README.md).
3. Ajoute des **tests inline** (`tests { … => fail | pass }`) : c'est la preuve
   « zéro faux positif ». Exemple :

   ```
   rule no_eval {
     meta { type: security  severity: error
       message: "Évite eval() : exécution de code arbitraire" }
     match { js, ts: eval($X)   py: eval($X) }
     tests {
       js { "eval(userInput)" => fail
            "JSON.parse(userInput)" => pass }
     }
   }
   ```

## Vérifier

```bash
cargo build -p vigie-cli
cargo test -p vigie-engine   # exécute la suite du moteur
./target/debug/vigie scan examples/   # essaie ta règle sur du code
```

Une règle n'est acceptée que si **tous ses exemples passent** et qu'elle ne
génère pas de faux positifs sur du code réel. La qualité prime sur la quantité.

## Style

- Français pour les messages destinés aux utilisateurs, anglais pour les
  identifiants de code.
- Une règle = un problème clair, un message qui explique *quoi* et *comment
  corriger*.

## Workflow Vigie

- Une branche et une pull request par évolution ; **aucun push direct sur `main`**.
- Messages de commit [Conventional Commits](https://www.conventionalcommits.org/fr/v1.0.0/)
  explicites : `feat:`, `fix:`, `refactor:`, `docs:`, `test:`, `ci:`, `chore:`…
- Avant toute PR : `cargo fmt --all --check`, `cargo clippy --workspace --all-targets`
  sans warning, `cargo test --workspace` vert.

## Récupérer les évolutions de Herald (upstream)

Vigie est un fork de [Herald](https://github.com/async-herald/herald) (voir
[NOTICE](NOTICE)). Herald est déclaré comme remote `upstream`, en lecture seule.

Configuration (une fois par clone) :

```bash
git remote add upstream https://github.com/async-herald/herald.git
git remote set-url --push upstream DISABLED   # interdit tout push accidentel vers Herald
git remote -v
```

Récupérer et examiner les nouveautés :

```bash
git fetch upstream --no-tags        # pas de tags : ils entreraient en conflit avec ceux de Vigie
git log --oneline main..upstream/main
git diff main...upstream/main --stat
```

Intégrer, toujours via une branche et une PR :

```bash
git switch -c chore/sync-upstream-AAAA-MM-JJ main

# Option A — reprendre des commits précis
git cherry-pick -x <sha>            # -x trace le commit Herald d'origine dans le message

# Option B — tout fusionner
git merge --no-ff upstream/main

git push -u origin chore/sync-upstream-AAAA-MM-JJ   # puis ouvrir la PR
```

Points d'attention lors d'une synchronisation :

- les fichiers renommés par Vigie (`herald-*` → `vigie-*`) produisent des conflits :
  les résoudre en conservant les noms Vigie ;
- les règles d'upstream (extension `.herald`) gardent leur langage : les renommer en `.vigie` ;
- ne jamais retirer une mention de copyright de Herald ;
- mettre à jour le commit de base de référence dans `NOTICE` et le CHANGELOG.
