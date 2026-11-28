# Nouveautés d'Async Herald

Chaque version a sa section « ## <version> » : elle est publiée telle quelle dans
« Mises à jour » de herald.codes (affichée par l'app) et annoncée sur Discord.
Une version sans section ne peut pas être publiée.

## 0.2.5
- Règles : la page d'une règle s'ouvre dans un panneau à droite, par-dessus la liste, qui reste visible. « Modifier » édite la règle dans le même panneau. Un clic à côté ou sur ✕ le referme (pendant une modification, seul « Annuler » ou ✕ le ferme).
- Plan : un clic sur une correction la déplie sur le projet. On y lit pourquoi c'est un problème et comment le corriger, puis chaque endroit où elle est trouvée, avec sa ligne de code et « Ouvrir », qui va à la ligne dans l'onglet Code.
- Nouvel onglet Paramètres dans chaque projet : fichiers et dossiers ignorés, règles désactivées et seuils, ajoutés avec « + » et retirés d'un clic. « Désactiver une règle » propose les règles existantes pendant la saisie (par identifiant ou par titre) et refuse un nom inconnu. Par défaut, ces réglages sont gardés dans l'app, sur cette machine : rien n'est écrit dans le projet. Si le projet a déjà un herald.config.json, il fait foi : l'onglet l'affiche tel quel, avec une note sur chaque réglage, et « Ouvrir dans l'éditeur » le modifie dans l'onglet Code.
- Fichiers ignorés : en plus d'un nom de dossier (dist), un chemin (src/legacy, src/legacy/**) ou un motif (*.min.js, **/*.generated.ts) est maintenant reconnu. Avant, seul le nom exact d'un dossier marchait.
- Nouvel onglet Versioning dans chaque projet, présenté comme l'onglet Patterns : en haut, le nombre de vérifications respectées, la note Versioning, la branche et le dépôt en ligne ; dessous, une boîte par vérification, problèmes en premier, marquée « Respecté », « À corriger » ou « À surveiller » avec une explication en mots simples (pourquoi c'est un problème, quoi faire). Les vérifications : clés privées, fichiers .env et de secrets commités, marqueurs de conflit oubliés, dossier de build, fichiers temporaires et artefacts lourds, lockfiles en double, nom de branche, messages des 20 derniers commits, changements non commités et synchronisation avec le distant. Un clic déplie les fichiers ou les commits en cause, et « Corriger » ouvre le plan. Un clic sur la carte Versioning de l'onglet Général ouvre l'onglet. Rien n'est modifié dans le dépôt et rien n'est envoyé.
- Raccourcis Ctrl dans l'éditeur de code : Ctrl+A, Ctrl+C, Ctrl+X, Ctrl+V, Ctrl+Z, Ctrl+Y et Ctrl+Maj+Z, Ctrl+S, Ctrl+/, Ctrl+] et Ctrl+[, Ctrl+Maj+K fonctionnent maintenant sous Windows et Linux, et aussi sur Mac en plus de Cmd. Sous Windows et Linux, Ctrl+flèches, Ctrl+Début/Fin et Ctrl+Retour arrière déplacent ou effacent par mot et par document. Les champs de saisie acceptent aussi Ctrl+A, Ctrl+C, Ctrl+X et Ctrl+V.
- Zig pris en charge : les fichiers `.zig` et `.zon` sont analysés, avec les règles de sécurité et de qualité (longueur et complexité des fonctions comprises). Les blocs `test "…"` sont reconnus comme du code de test.
- Faux positifs « Jeton/secret en clair » : les jetons écrits pour des tests ne sont plus signalés. Les tests placés dans un fichier de code sont reconnus (modules `#[cfg(test)]` en Rust, fonctions `test_…` et classes `Test…` en Python, blocs `describe`, `it` et `test` et tests intégrés Vitest en JavaScript et TypeScript), ainsi que plus de fichiers de test (`tests.py`, `conftest.py`, `*_spec.rb`, `*Test.java`, `*Tests.cs`, `*.e2e.ts`, `*.cy.ts`, dossiers `test-utils`, `cypress`, `playwright`). Les valeurs d'exemple évidentes (`EXAMPLE`, `placeholder`, `xxxx`, identifiants `user:password@localhost`) ne sont plus signalées non plus. Une clé privée reste signalée partout, tests compris.
- Faux positif « Code jamais exécuté » : du texte de page (JSX d'un composant React, par exemple une page de CGU) n'est plus pris pour du code placé après un `return`. La règle ne juge plus un bloc que l'analyseur n'a pas pu lire entièrement.

## 0.2.4
- Éditeur de règles : dans l'écran Règles, « Nouvelle règle » ouvre un éditeur de règles `.herald` avec la vérification en direct (lecture de la règle, identifiant libre, résultat de chaque test). « Mes règles » liste vos règles, gardées sur cette machine et ajoutées aux règles officielles à la prochaine analyse.
- Chaque règle a sa page : pourquoi, comment corriger, la source et ses tests. « Modifier » permet aussi de créer votre version d'une règle officielle, qui la remplace dans vos analyses ; « Revenir à la version officielle » l'annule.
- Monorepo : l'onglet Général donne une note par paquet (workspaces npm, yarn, pnpm, lerna, Cargo, go.work, ou dossiers apps/, packages/, services/…). « Analyser à part » ajoute un paquet comme projet.
- Gros projets : jusqu'à 50 000 fichiers analysés par défaut (5 000 avant), réglable dans Réglages > Analyse jusqu'à 100 000. La mémoire utilisée est bornée et nettement réduite, l'analyse locale n'est plus coupée au bout de 50 secondes, et l'en-tête du projet signale quand la limite est atteinte.
- Faux positif : sur chaque erreur du plan, un bouton ouvre une fenêtre pour signaler un faux positif à l'équipe Herald, avec un commentaire et, seulement si vous l'acceptez, l'extrait de code. Vos signalements et leur statut sont dans Réglages > Signalements.
- Réglages réorganisés en onglets (Compte, Apparence, Analyse, Données, Signalements, À propos), ouverts depuis le bas de la barre latérale, à côté du compte.
- Avant la toute première analyse, l'app demande si vos analyses doivent apparaître dans le fil public.

## 0.2.2
- Mac Intel : l'app fonctionne maintenant sur tous les Mac, Apple Silicon et Intel (app universelle), avec le .dmg comme avec `brew install herald`. Sur un Mac Intel, macOS refusait de l'ouvrir (« n'est pas prise en charge par ce Mac »).

## 0.2.1
- Analyse depuis VS Code : l'extension Async Herald lance maintenant l'analyse avec l'app installée sur la machine, sans ouvrir sa fenêtre. Même note et mêmes règles que dans l'app, l'analyse compte dans le quota du compte et apparaît dans l'historique ; aucun fichier n'est envoyé.
- « Voir dans Async Herald », depuis l'extension, ouvre l'app sur le projet (ajouté s'il n'y était pas).

## 0.2.0
- Nouvel onglet Général, ouvert en premier : l'annonce du héraut (la note et son évolution, ce qui reste critique), puis quatre axes en grandes cartes, Sécurité, Qualité, Architecture (Pattern, Versioning, DevOps et Tests) et Dépendances, chacun avec sa note, ses problèmes, sa règle la plus fréquente ou ses alertes CVE, et la courbe de ses dernières analyses. Un clic sur une carte ouvre l'onglet de la catégorie.
- En-tête de projet unique sur tous les onglets (nom, chemin, dernière analyse) et onglets soulignés. La carte du code passe dans l'onglet Code (bascule Éditeur / Carte du code).
- Les grands nombres sont séparés par milliers (« 19 357 problèmes »).
- Nouvel onglet Patterns dans chaque projet. Chaque pattern de conception (responsabilité unique, DRY, MVC, couplage, frontières de modules, état partagé, injection de dépendances) a sa carte avec une icône et son état. Un clic ouvre sa page, avec un schéma « à éviter / à faire », des astuces et tous les endroits de votre code à revoir.
- L'onglet Revue est retiré. « Ouvrir » dans le Plan ouvre maintenant le problème directement dans l'onglet Code, à la bonne ligne.
- L'analyse et l'onglet Code ignorent les fichiers qui ne sont pas du code du projet : ceux exclus par les .gitignore, les caches et dossiers d'outils cachés (.venv, .gradle…), les produits de compilation (DerivedData, Pods, .app, .framework…) et les environnements Python.
- Alertes CVE : filtres par projet, par gravité et « Non lues seulement », et pagination par 20 alertes.
- Style du héraut : l'ange annonce les nouvelles de vos projets dans la vue d'ensemble et dans l'onglet Général.
- Thème sombre : dans les Réglages, section Apparence, choisissez Clair, Sombre ou Système (suit l'apparence de macOS, y compris quand elle change). Le choix est gardé d'une ouverture à l'autre.
- Panneau de la note épuré : la lettre en très grand, la note sur 100 et une phrase (évolution, palier suivant et correction qui suffit à l'atteindre, ou effet des corrections cochées), puis la relance et les exports PDF et Markdown.
- Dépendances : un clic sur un paquet (ou sur « Corriger ») ouvre sa fiche, avec ses vulnérabilités et la commande adaptée à l'outil du projet (npm, yarn, pnpm, bun, cargo, pip, poetry, uv, pipenv, go, composer). « Corriger » l'exécute dans le dossier du projet en affichant la sortie, puis propose de relancer l'analyse.
- Vue d'ensemble en tableau : les projets rangés en trois colonnes (urgent, à améliorer, en bonne santé), chacun avec sa note, son évolution, la courbe de ses notes, ses critiques, problèmes et alertes CVE ; le héraut annonce les projets en urgence et ceux en bonne santé.
- Pendant l'analyse, la progression s'affiche dans le bandeau du héraut de l'onglet Général (« Le héraut analyse ») : étape réelle du moteur, fichiers lus sur le total, temps écoulé, problèmes trouvés, dernier fichier lu et barre de progression ; sur les autres pages, une carte discrète en haut donne les mêmes informations. La page reste utilisable dessous.

## 0.1.9
- Pendant une analyse, une barre en bas de la fenêtre montre la mémoire et le processeur utilisés par Herald, avec leur courbe et le pic.
- Connexion avec Google ou GitHub fiable sous Firefox.
- Herald est gratuit : 100 analyses par jour pour tous et toutes les catégories détaillées, sans abonnement.
- Le code de l'app est open source : github.com/async-herald/herald.

## 0.1.8
- Barre des ressources pendant l'analyse, correctif de connexion sous Firefox, fin de l'abonnement.
