# Jeu de données

Les journaux du honeypot sont publiés en données ouvertes, sous licence
[CC BY 4.0](../LICENCE-DONNEES.md). Ils sont réutilisables librement, y compris à
des fins commerciales, à condition de citer la source.

## Téléchargement

Les fichiers sont joints à une *release* GitHub plutôt que versionnés dans le
dépôt : 197 Mo de fichiers compressés alourdiraient chaque clonage, pour
toujours.

[Release `donnees-2026-04-01-au-2026-12-19`](https://github.com/bouh-d/honeypot-analysis/releases/tag/donnees-2026-04-01-au-2026-12-19)

| Fichier | Contenu | Événements |
|---|---|---:|
| `cowrie-2026-04.tar` | 1er au 30 avril | 411 547 |
| `cowrie-2026-05.tar` | mai | 521 538 |
| `cowrie-2026-06.tar` | juin | 943 447 |
| `cowrie-2026-07.tar` | juillet | 1 238 729 |
| `cowrie-2026-08.tar` | août | 1 338 364 |
| `cowrie-2026-09.tar` | septembre, panne incluse | 941 342 |
| `cowrie-2026-10.tar` | octobre | 1 225 917 |
| `cowrie-2026-11.tar` | novembre | 1 148 403 |
| `cowrie-2026-12.tar` | 1er au 19 décembre | 845 646 |
| `SHA256SUMS` | empreintes des archives | |

```bash
sha256sum -c SHA256SUMS
for f in cowrie-2026-*.tar; do tar xf "$f"; done
```

Chaque archive contient un fichier par jour, `cowrie.json.AAAA-MM-JJ.gz` : un
événement JSON par ligne, compressé avec gzip. C'est le format qu'écrit Cowrie,
décrit dans [logging.md](logging.md).

Les releases précédentes, arrêtées au
[1er octobre](https://github.com/bouh-d/honeypot-analysis/releases/tag/donnees-2026-04-01-au-2026-10-01) et au
[7 décembre](https://github.com/bouh-d/honeypot-analysis/releases/tag/donnees-2026-04-01-au-2026-12-07), restent en ligne. Leurs
archives des mois complets sont identiques, octet pour octet, à celles de la
nouvelle ; seule celle du dernier mois, alors incomplet, a changé.

L'archive d'avril a été remplacée le 20 décembre 2026 dans les trois releases,
avec leur `SHA256SUMS`, pour en retirer les sessions de test décrites plus bas.

## Ce que contient le jeu

| | |
|---|---|
| Période | du 1er avril au 19 décembre 2026 inclus, 263 jours, heures UTC |
| Événements | 8 614 933 |
| Connexions | 1 299 556 |
| Adresses IP sources distinctes | 26 717 |
| Tentatives d'authentification | 1 213 187 |
| Commandes saisies | 787 972 |
| Capteur | un seul : Cowrie 2.9.16, SSH sur le port 22, VPS en Allemagne |

Tous les types d'événements de Cowrie sont présents : connexions, bannières et
algorithmes des clients, tentatives d'authentification, commandes, dépôts de
fichiers avec leur empreinte SHA-256, demandes de tunnel et leur contenu.

## Ce qui a été modifié

Quatre transformations, et aucune autre. Elles sont faites par
[`analyse/exporter.py`](../analyse/exporter.py), testé dans
[`tests/test_exporter.py`](../tests/test_exporter.py).

**L'adresse du capteur est remplacée par `192.0.2.1`**, une adresse réservée à
la documentation (RFC 5737). Le remplacement porte sur tous les champs, pas
seulement sur l'adresse de destination : certains outils d'attaque injectent
l'adresse visée ailleurs. Sur la période, elle a été remplacée dans
236 bannières de clients SSH, 240 tentatives où elle servait de nom
d'utilisateur, 14 mots de passe essayés et 3 commandes, en plus des
1 299 556 connexions.

**Les sessions de test sont retirées.** Le 1er avril, jour de la mise en
service, huit sessions ont été ouvertes depuis deux adresses pour vérifier que
le honeypot répondait : 64 événements, dont six authentifications et huit
commandes. Ce ne sont pas des attaques, et elles ne figurent pas dans le jeu. Le
premier événement publié est la première connexion venue d'ailleurs, à
10 h 50 UTC.

**Les champs `message`, `sensor` et `uuid` sont retirés.** `message` recopie les
autres champs sous forme de texte, adresse du capteur comprise. `sensor` et
`uuid` sont constants et propres à l'installation.

**Les lignes illisibles sont écartées.** Il y en a 12, presque toutes écrites
pendant la panne de septembre, quand le disque plein coupait les écritures en
plein milieu.

Tout le reste est publié tel qu'enregistré : adresses IP sources, identifiants
et mots de passe essayés, commandes, URL de téléchargement, empreintes.

## Ce qui n'est pas publié

| | Raison |
|---|---|
| Les binaires capturés, 330 au 20 décembre | programmes malveillants actifs ; leurs empreintes SHA-256 sont dans les événements |
| Les transcriptions de terminal | elles montrent l'adresse du capteur : le faux `ifconfig` de Cowrie l'affiche, et des attaquants la tapent eux-mêmes |
| Le journal applicatif `cowrie.log` | doublon du JSON, en texte, adresse du capteur comprise |
| Les fichiers `archive_*.json.gz` | doublons intégraux des fichiers quotidiens |

## Qualité des données

**La panne de septembre est dans le jeu.** Du 24 septembre à 21 h 40 au
1er octobre à 12 h 15, le disque était plein et la collecte quasi nulle. Seuls
quelques centaines d'événements par jour passaient, dans les minutes suivant le
basculement de minuit. Le 1er octobre entre minuit et 2 h 40, une rafale de
40 585 événements correspond vraisemblablement à des sessions qui échouaient
aussitôt ouvertes et à des bots qui se reconnectaient en boucle. Cette fenêtre
est à écarter de toute analyse de tendance. Chronologie détaillée dans
[exploitation.md](exploitation.md).

**Deux coupures brèves le 30 octobre.** Vers 20 h, Cowrie a été arrêté deux
fois par manque de mémoire, et relancé chaque fois en dix secondes. Certains
matins, la mise à jour automatique du système le redémarre aussi, en deux
secondes. Ces trous sont négligeables à l'échelle d'une journée. Détail dans
[exploitation.md](exploitation.md).

**Le taux d'authentification réussie est un réglage, pas une mesure.** Cowrie
accepte `root` avec presque n'importe quel mot de passe. Voir le
[rapport](rapport-2026-04_2026-09.md).

**Un seul capteur, une seule adresse, un seul hébergeur.** Les chiffres
décrivent ce qu'a reçu cette machine, pas l'ensemble d'Internet.

**Faible interaction.** Rien ne s'exécute : on observe les intentions, jamais ce
qui se passerait après l'exécution d'une charge.

## Adresses IP sources

Elles sont publiées telles qu'enregistrées. Une grande partie appartient
vraisemblablement à des machines compromises — box, caméras, serveurs mal
protégés — dont les propriétaires ignorent tout de cette activité. Une adresse
vue ici à une date donnée ne désigne pas forcément le même équipement, ni le
même propriétaire, aujourd'hui. Ces données sont destinées à la détection et à
la recherche.

## Retrouver les résultats publiés

Le rapport s'arrête au 24 septembre, avant la panne. Il a été calculé sur les
journaux bruts, sessions de test comprises. À partir des fichiers extraits, la
commande suivante redonne donc
[`resultats/stats-2026-04-01_2026-09-24.json`](../resultats/stats-2026-04-01_2026-09-24.json)
à ces huit sessions près : 824 793 connexions au lieu de 824 801, 809 397
tentatives d'authentification au lieu de 809 403, 363 356 commandes au lieu de
363 364 et 17 786 adresses au lieu de 17 788.

```bash
python3 analyse/analyse.py \
    cowrie.json.2026-0[4-8]-*.gz \
    cowrie.json.2026-09-[01]?.gz cowrie.json.2026-09-2[0-4].gz \
    -o stats.json
```

Ce contrôle a été fait avant publication, le 2 octobre : le fichier ressortait
alors à l'identique, date de génération mise à part. Il a été refait le
20 décembre après le retrait des sessions de test, et l'écart tient à elles
seules.

## Citer

> bouh-d, *Honeypot SSH Cowrie : journaux du 1er avril au 19 décembre 2026*,
> https://github.com/bouh-d/honeypot-analysis, licence CC BY 4.0.

## Publier une nouvelle période

Sur le serveur. L'adresse du capteur et celles des postes de test sont passées
en argument, pour ne jamais figurer dans le dépôt ; `--adresse-test` se répète
autant de fois qu'il y a d'adresses. On réexporte toute la période, jusqu'au
dernier jour complet :

```bash
python3 analyse/exporter.py /home/cowrie/cowrie/var/log/cowrie \
    --adresse-capteur <adresse du serveur> \
    --adresse-test <adresse d'un poste de test> \
    --debut 2026-04-01 --fin <dernier jour complet> -o /tmp/export --par-mois
```

Les archives sont reproductibles : à journaux identiques, l'export redonne les
mêmes octets, donc les mêmes empreintes. Comparer le nouveau `SHA256SUMS` à
celui de la release précédente vérifie que les mois déjà publiés n'ont pas
bougé. C'est ce qui a été fait le 8 et le 20 décembre. Une seule archive a changé
depuis sa première publication : celle d'avril, le 20 décembre, quand les
sessions de test en ont été retirées. Elle ne diffère de l'ancienne que par ces
64 lignes.
