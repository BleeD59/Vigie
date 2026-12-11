# Plugins externes

Vigie peut lancer des outils tiers que **vous installez vous-même** (Vigie ne
les embarque pas). Leurs résultats rejoignent le rapport, la notation et la
checklist ASVS.

| Plugin | Rôle | Licence | Version dont les options ont été vérifiées |
|---|---|---|---|
| `gitleaks` | secrets dans les fichiers | MIT | 8.30.1 |
| `trufflehog` | secrets (sans vérification en ligne) | AGPL-3.0 | 3.100.1 |
| `trivy` | dépendances et IaC | Apache-2.0 | 0.77.0 |
| `checkov` | IaC | Apache-2.0 | 3.4.14 |
| `opengrep` | SAST avec **vos** règles locales | LGPL-2.1 | 2.1.0 |

## Configuration

`vigie plugins` affiche l'emplacement du fichier `plugins.toml` (dossier de
configuration de l'utilisateur, ou `$VIGIE_HOME/config/`) et l'état de
chaque outil.

```toml
# plugins.toml — configuration de l'utilisateur, jamais lue dans le projet audité
enabled = ["gitleaks", "trivy"]   # exécutés à chaque analyse
timeout_secs = 600

[trivy]
cache_dir = "/opt/trivy-cache"    # base Trivy préchargée (mode hors ligne)

[opengrep]
rules = ["/opt/regles-opengrep"]  # obligatoire : aucune règle en ligne

[checkov]
path = "/usr/local/bin/checkov"   # facultatif : sinon recherche dans le PATH
```

Ponctuellement : `vigie scan . --plugins gitleaks,checkov`.

## Garanties et limites

- Aucun plugin n'est exécuté sans demande explicite de l'utilisateur.
- Binaires et règles situés dans le projet audité : refusés.
- Les outils tournent dans un dossier temporaire et écrivent leur rapport
  hors du projet. Options hors ligne : voir `docs/VERIFICATIONS.md`.
- Vigie ne peut pas garantir l'absence totale de trafic réseau d'un outil
  tiers : utilisez un environnement sans réseau (`docker run --network none`,
  pare-feu) si c'est une exigence.
- Trivy hors ligne exige une base déjà présente dans son cache ; sans elle,
  le contrôle est signalé « non effectué ».
- gitleaks applique un éventuel `.gitleaks.toml` du projet (qui peut exclure
  des fichiers) : le rapport le signale.

## Tests dynamiques (phase 5)

Nuclei (MIT) et OWASP ZAP (Apache-2.0) **attaquent** l'application ciblée :
à réserver à une application de test qui vous appartient.

```toml
# plugins.toml
dast_allowed_targets = ["https://staging.example.com"]   # la machine locale est toujours permise

[nuclei]
templates = ["/opt/nuclei-templates"]   # modèles locaux, obligatoires

[zap]
path = "/opt/zaproxy/zap.sh"
```

```sh
vigie scan . --dast-target http://localhost:3000 --dast-tools nuclei,zap
# CI (sans terminal) : confirmation explicite par le nom d'hôte
vigie scan . --dast-target https://staging.example.com --dast-confirm staging.example.com
```

Test IDOR / BOLA intégré (lecture seule, GET) :

```toml
# idor.toml — contient des jetons : ne le versionnez pas
[[users]]
name = "alice"
headers = { Authorization = "Bearer …" }

[[users]]
name = "bob"
headers = { Authorization = "Bearer …" }

[[resources]]
url = "http://localhost:3000/api/factures/1"
owner = "alice"
```

`vigie scan . --dast-target http://localhost:3000 --dast-idor idor.toml`

Limites : écriture non testée (aucune requête modifiante) ; ZAP `-quickurl`
peut suivre des liens du site ; une cible distante doit être listée
explicitement.
