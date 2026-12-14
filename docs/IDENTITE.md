# Identité graphique — « Vigie — Cyber Watch »

Vigie est un centre de supervision de la sécurité du code : bleu nuit
profond, accents turquoise, lignes fines, aucune animation permanente.
L'identité angélique héritée de Herald est retirée ; les mentions de licence
et l'attribution à Herald (AGPL-3.0-only) restent dans `NOTICE`, le README
et l'écran « À propos ».

## Symbole

Un phare de surveillance maritime géométrique : lanterne, galerie, tour à
bandes, porte, deux faisceaux latéraux. Tracés originaux (Vigie,
AGPL-3.0-only), sans texte.

| Fichier | Usage |
|---|---|
| `apps/desktop/assets/brand/vigie-logo.svg` | Logo principal, turquoise `#2DD4BF`, fond transparent |
| `apps/desktop/assets/brand/vigie-logo-mono.svg` | Monochrome (`currentColor`) : logo de l'app, teinté par le thème |
| `apps/desktop/assets/brand/vigie-logo-small.svg` | Simplifié pour 16 à 32 px (sans bandes ni porte) |
| `apps/desktop/assets/brand/vigie-app-icon.svg` | Icône d'application : logo sur carré arrondi bleu nuit |
| `apps/desktop/assets/brand/vigie-app-icon-small.svg` | Icône d'application simplifiée (16 à 32 px) |
| `apps/desktop/assets/brand/png/vigie-{16…1024}.png` | PNG d'icône (16, 24, 32 depuis la version simplifiée ; 48 à 1024 depuis la principale) |
| `apps/desktop/assets/windows/vigie.ico` | Icône Windows : 16, 24, 32, 48, 64, 128, 256 px |

Régénération (librsvg et ImageMagick) :

```sh
cd apps/desktop/assets/brand
for s in 16 24 32; do rsvg-convert -w $s -h $s vigie-app-icon-small.svg -o png/vigie-$s.png; done
for s in 48 64 128 256 512 1024; do rsvg-convert -w $s -h $s vigie-app-icon.svg -o png/vigie-$s.png; done
convert png/vigie-{16,24,32,48,64,128,256}.png ../windows/vigie.ico
```

Le `.icns` macOS est assemblé par `scripts/bundle-macos.sh` depuis ces PNG ;
le paquet Linux installe `png/vigie-256.png`.

## Couleurs (`apps/desktop/src/theme.rs`)

| Jeton | Sombre (principal) | Clair |
|---|---|---|
| `bg_page` (fond) | `#0B1120` | `#F1F5F9` |
| `bg_sidebar` | `#0F172A` | `#E8EEF5` |
| `bg_surface` (cartes) | `#151F32` | `#FFFFFF` |
| `bg_hover` | `#1B2A40` | `#EEF3F8` |
| `bg_active` (sélection) | `#16383E` | `#D5F3EF` |
| `border` | `#263449` | `#D5DEE8` |
| `accent` / survol / pressé | `#2DD4BF` / `#5EEAD4` / `#14B8A6` | `#14B8A6` / `#2DD4BF` / `#0F766E` |
| `ink` / `ink_muted` / `ink_soft` | `#F1F5F9` / `#94A3B8` / `#64748B` | `#0F172A` / `#475569` / `#64748B` |
| `severity_critical` | `#EF4444` | `#DC2626` |
| `severity_high` | `#F97316` | `#EA580C` |
| `severity_medium` | `#FBBF24` | `#CA8A04` |
| `severity_low` | `#60A5FA` | `#2563EB` |
| `success` | `#22C55E` | `#15803D` |
| `severity_unknown` | `#64748B` | `#64748B` |

« Faible » reste bleu, jamais le vert de réussite : une vulnérabilité faible
ne doit pas ressembler à un contrôle réussi. Un statut n'est jamais porté par
la couleur seule : chaque badge a un libellé et une icône.

Correspondance des gravités : le moteur donne trois niveaux (erreur,
avertissement, info), affichés « Critique » (rouge), « Attention » (orange) et
« Info » (bleu). Les niveaux « élevée / modérée » de la maquette n'existent pas
dans le moteur : ils ne sont pas simulés.

## Typographie

Polices embarquées (SIL OFL 1.1, `assets/fonts/OFL.md`), aucune chargée depuis
Internet :

- **Inter** : interface ;
- **Space Grotesk** : nom VIGIE, titres d'écran, notes et compteurs ;
- **JetBrains Mono** : chemins, identifiants (règles, CVE), code.

Échelle (`theme::metrics`) : 11 (badges), 12 (secondaire), 13 (listes
denses), 14 (standard), 16 (titre de carte), 20 (section), 26 (titre d'écran),
28 (compteurs), 40 (notes).

## Dimensions

Grille de 4 px ; rayons 12 (cartes), 8 (boutons), 6 (badges) ; boutons
principaux 38 px ; lignes de menu 36 px ; menu latéral 248 px, 64 px réduit.

## Structure de l'app

1. **Menu latéral** : phare, VIGIE, « Audit de sécurité du code » ; groupes
   *Espace projet* (Projets, Vue d'ensemble, Analyse, Cartographie),
   *Cybersécurité* (Vulnérabilités, Secrets, Dépendances, Contrôle d'accès,
   LLM & MCP, OWASP / ASVS, Alertes CVE), *Configuration* (Bases locales,
   Règles, Plugins, Paramètres) ; badges réels ; version ; mode réduit.
2. **En-tête** : garanties (« Hors ligne » remplacé par « En ligne : … »
   pendant une opération réseau lancée par vous ou planifiée dans les réglages :
   mise à jour des bases, actualisation d'un dépôt cloné), sélecteur de projet,
   « Actualiser » (dépôt cloné uniquement), « Lancer un audit ».
3. **Contenu**.
4. **Barre de statut** : dernier audit (terminé ou partiel, durée), fichiers
   analysés, bases locales (« vérifiées » seulement après une revérification
   réussie de la signature et des SHA-256 pendant la session), export HTML.

## Tableau de bord

Calculé uniquement depuis le rapport d'audit du moteur
(`apps/desktop/src/model/dashboard.rs`), enregistré localement après chaque
audit :

- notes sécurité et qualité (jauges dessinées, plafonds, note partielle) ;
- couverture : phases exécutées, complètes, partielles, non exécutées (une
  phase est partielle si l'un de ses contrôles n'a pas pu être fait ; les
  tests dynamiques ne sont lancés que par la CLI) ;
- constats de sécurité par gravité, constats de qualité ;
- phases de l'audit avec leur état (aucune barre de progression : le moteur
  ne fournit pas de pourcentage par phase) ;
- constats prioritaires, triés par le moteur, ouvrant la fiche du problème.

Les libellés « Risque faible / modéré / élevé / critique » et « Très bonne /
Bonne / Moyenne / À améliorer » suivent les seuils de couleur de l'app (80,
60, 40) ; ils ne changent pas les notes.
