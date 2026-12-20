# Aegis : installeurs

Ce dépôt ne contient aucun code source. Il publie les installeurs d'Aegis, la plateforme
d'audit Active Directory, sous forme de fichiers joints aux releases.

## Télécharger

La dernière version est sur la page
[Releases](../../releases/latest). Chaque release porte le numéro de version (`v1.0.3`) et
joint `Aegis-Setup.exe`.

Le tableau de bord d'Aegis interroge cette page pour savoir si une version plus récente
existe, sans jeton ni compte.

## Ce que le dépôt contient

- ce fichier ;
- les contrôles automatiques, dans `.github/`.

Rien d'autre n'y est accepté : une modification qui ajoute un autre fichier est refusée.

## Contrôles automatiques

Avant et après chaque publication, un contrôle ouvre les installeurs et cherche :

- des fichiers qui ne doivent jamais partir : identifiants, clés, certificats, bases de
  données, fichiers de débogage (`.pdb`) ;
- des chemins de compte ou de dossier synchronisé laissés par la machine de build ;
- des clés privées ;
- une liste de termes confidentiels, conservée dans les secrets du dépôt et jamais écrite
  dans le dépôt ni dans les journaux.

Une release qui échoue au contrôle repasse aussitôt en brouillon et n'est plus
téléchargeable. Les journaux du contrôle nomment la règle et le fichier, jamais le texte
trouvé.

## Signaler un problème

Ouvrez une issue sans y joindre de capture ni de journal : décrivez seulement la version et
ce que vous avez observé.
