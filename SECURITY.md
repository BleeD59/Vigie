# Politique de sécurité

## Signaler une vulnérabilité

Ne publiez pas de ticket public. Utilisez le **signalement privé de
vulnérabilité** de GitHub : onglet *Security* → *Report a vulnerability* du
dépôt [BleeD59/Vigie](https://github.com/BleeD59/Vigie/security/advisories/new).

Indiquez la version (`vigie --version`), la plateforme, les étapes de
reproduction et l'impact. Vigie est maintenu sur le temps libre : pas de
délai garanti, mais chaque signalement reçoit une réponse et un correctif est
publié dès que possible, avec crédit si vous le souhaitez.

## Versions suivies

Seule la dernière version publiée reçoit des correctifs de sécurité.

## Périmètre

Sont notamment dans le périmètre :

- exécution de code ou écriture de fichiers à partir d'un dépôt **analysé**
  (Vigie doit rester en lecture seule sur le code audité) ;
- contournement de la vérification de signature des bases (`vigie update`,
  `vigie bundle import`) ou des binaires publiés ;
- accès réseau pendant une analyse hors `--online`, `--supabase-url` et des
  cibles DAST explicitement autorisées ;
- injection dans les rapports HTML/Markdown/SARIF ;
- fuite d'un secret détecté (les secrets sont masqués dans les rapports).

Hors périmètre : faux positifs et faux négatifs des règles (ouvrez un ticket
public), vulnérabilités des dépôts analysés.

## Vérifier une version

```sh
minisign -Vm SHA256SUMS -p keys/vigie.pub   # clé 8E3164C640174549
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify vigie-<version>-<cible>.tar.gz --repo BleeD59/Vigie
```

La clé publique de Vigie est aussi compilée dans le binaire : une base
non signée par elle est refusée.
