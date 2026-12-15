# Sécurité de Sèmè Kids

Ce document décrit les protections en place, les tests effectués (avec leurs résultats réels)
et les **risques résiduels connus**. Aucune application n'est invulnérable ; ce qui suit est
ce qui a été vérifié, rien de plus.

## Conditions du test (19 novembre 2026)

- Serveur identique à la production : `DEBUG` désactivé, HTTPS, gunicorn 3 processus,
  PostgreSQL 16, compteurs anti-abus partagés en base, clés fournies par l'environnement.
- Comptes de chaque rôle (développeur principal, sous-développeur, administrateur),
  double authentification active.
- Script : [`security/pentest.py`](security/pentest.py) (rejouable, voir en bas).

## Résultat de la campagne d'attaques : 55 vérifications, 0 faille

Dernière campagne : 15 décembre 2026, après correction des failles listées plus bas.

```
    [OK  ] Config · En-têtes de sécurité HTTP 
    [OK  ] Config · CSP sans 'unsafe-inline' ni 'unsafe-eval' — default-src 'self'; script-src 'self'; style-src 'self'; img
    [OK  ] Config · Bannière serveur masquée — web
    [OK  ] Config · Page 404 sans trace technique (DEBUG off) 
    [OK  ] Config · Injection d'en-tête Host refusée — 400
    [OK  ] Config · Fichiers sensibles inaccessibles (17 chemins) 
    [OK  ] Config · Méthodes HTTP dangereuses refusées 
    [OK  ] Config · robots.txt interdit l'indexation 
    [INFO] Config · Cookies : Secure + HttpOnly + SameSite — vérifié dans la catégorie Authentification
    [OK  ] Auth · 18 pages internes inaccessibles sans connexion 
    [OK  ] Auth · Mot de passe seul (sans code 2FA) insuffisant 
    [OK  ] Auth · Force brute du code 2FA bloquée (déconnexion après 6 essais) 
    [OK  ] Auth · Rejeu d'un code 2FA déjà utilisé refusé — [True, False]
    [OK  ] Auth · Force brute du mot de passe bloquée (429 après 5 essais) — [200, 200, 200, 200, 200, 429, 429]
    [OK  ] Auth · Usurpation X-Forwarded-For ne contourne pas le blocage — [429, 429, 429]
    [OK  ] Auth · Pas d'énumération des comptes (message + durée) — existant 125 ms / inconnu 120 ms, réponses identiques=True
    [OK  ] Auth · Fixation de session impossible (nouvel identifiant à la connexion) — 23qbjp
    [OK  ] Auth · Cookie de session Secure + HttpOnly + SameSite — {'secure': True, 'httponly': True, 'samesite': 'Lax'}
    [OK  ] Auth · Déconnexion forcée par simple lien (GET) impossible — 405
    [OK  ] Auth · Redirection ouverte après connexion impossible — /espace/
    [OK  ] CSRF · 6 actions refusées sans jeton CSRF / depuis un autre site 
    [OK  ] CSRF · Formulaire d'inscription public protégé par CSRF — 403
    [OK  ] CSRF · API de vérification : sans effet sensible (lecture seule, aucune donnée renvoyée) — {'status': 'valid', 'checked_at': '15/12/2026 à 08:14', 'event': 'Pèlerinage test'}
    [OK  ] Accès · Administrateur : jamais de QR/PDF ni de pages techniques (24 tentatives) 
    [OK  ] Accès · Aucun QR / code signé visible par l'administrateur 
    [OK  ] Accès · Page d'accueil de l'administrateur : aucune donnée d'enfant ni de famille 
    [OK  ] Accès · Développeur principal : effacement possible à tout moment (formulaire affiché) 
    [OK  ] Accès · Identifiant inexistant -> 404 propre (pas d'erreur 500) 
    [OK  ] Accès · Sous-développeur limité à son rôle 
    [INFO] Injection · Formulaire public : charges hostiles acceptées sans erreur (10/10) 
    [OK  ] Injection · XSS stockée : aucune charge exécutable dans les pages (public + admin) 
    [OK  ] Injection · Injection de gabarit {{7*7}} non évaluée 
    [OK  ] Injection · Injection SQL dans la recherche sans effet (ORM paramétré) — 0.1s
    [OK  ] Injection · API de vérification robuste aux entrées malformées 
    [OK  ] Injection · Routes publiques refusent les identifiants malformés — 404/404
    [OK  ] Injection · Génération PDF avec noms hostiles sans plantage — 118980 octets
    [OK  ] Injection · Nom de fichier PDF assaini (pas d'injection d'en-tête) — attachment; filename="bracelets-pelerinage-test-famille-xss-li.pdf"
    [OK  ] Logique · Course : 30 envois simultanés sur un lien de 5 places — 5 inscription(s) en base, réponses={'ok': 5, '302': 9, '410': 16}
    [OK  ] Logique · Références SK-xxxx uniques sous concurrence (vérif. base ci-dessous) 
    [OK  ] Logique · Quotas absurdes ou incohérents refusés (7 cas) 
    [OK  ] Logique · Devinette de liens d'inscription : rien trouvé (40 essais, 192 bits) 
    [OK  ] Logique · Invitation utilisée une seule fois même en simultané — [302, 404, 404, 404, 404, 404, 404, 404]
    [OK  ] QR · Bracelet authentique reconnu 
    [OK  ] QR · 9 falsifications détectées 
    [OK  ] QR · Signature transplantée sur un autre identifiant détectée 
    [OK  ] QR · Énumération d'identifiants : aucune information obtenue — {'forged'}
    [OK  ] QR · La page du bracelet ne contient aucune donnée (tout est dans le fragment local) 
    [OK  ] Audit 15/12 · Site piégé : aucun cookie de session imposé (pas de déconnexion forcée) 
    [OK  ] Audit 15/12 · Mot de passe seul : impossible de configurer sa propre 2FA sur un compte — connexion 302 -> page du code 403
    [OK  ] Audit 15/12 · Aucun jeton de lien secret dans les journaux du serveur 
    [OK  ] DoS · Corps de requête énorme refusé — 400
    [OK  ] DoS · Trop de champs de formulaire refusés — 400
    [OK  ] DoS · Mot de passe géant ne bloque pas le serveur — 200 en 0.11s
    [OK  ] DoS · Limitation de débit de l'API partagée entre les 3 processus — 59 acceptés puis 429
    [OK  ] DoS · En-têtes HTTP géants refusés — 431
```

Contrôles complémentaires :

| Contrôle | Résultat |
|---|---|
| Vidage complet de la base (`pg_dump`) **et sessions décodées** : noms, numéros, paroisses, jetons de liens, liens de réinitialisation, secrets 2FA | **0 occurrence** (vérifié le 15/12 ; voir faille K : le 1er audit n'avait pas décodé les sessions) |
| Mots de passe | Argon2id |
| Liens d'inscription, invitations | seule une empreinte HMAC-SHA256 est stockée |
| Secrets 2FA | chiffrés en base |
| `pytest` (110 tests unitaires et d'intégration) | 110 réussis |
| `bandit` (analyse statique Python) | 0 problème |
| `pip-audit` (vulnérabilités connues des dépendances) | 0 vulnérabilité |
| `manage.py check --deploy` | 0 avertissement |
| `semgrep` | **non exécuté** (règles non téléchargeables depuis l'environnement de test) |

## Failles trouvées pendant l'audit, puis corrigées

| Problème | Gravité | Correction |
|---|---|---|
| Blocage volontaire du compte de l'administrateur : 5 mauvais mots de passe sur son e-mail, depuis n'importe où, bloquaient sa connexion 15 min | Moyenne (déni de service ciblé) | Blocage par couple (compte, IP) + plafond global plus haut par compte |
| Compteurs anti-abus non partagés entre les processus (×3 essais) et remis à zéro à chaque redémarrage | Moyenne | Compteurs en base (ou Redis) partagés et persistants |
| Méthode `TRACE`/`PUT`/`DELETE` acceptée sur certaines pages | Faible (pas d'écho de la requête) | Seules `GET`, `HEAD`, `POST` sont acceptées partout |
| Page d'erreur 500 dépendante de la base : si la base tombe, réponse brute sans en-têtes de sécurité | Faible | Page 500 statique, sans accès à la base |
| Connexions à la base inutilisables après une coupure | Faible (disponibilité) | `CONN_HEALTH_CHECKS` |
| Bannière du serveur web (nom et version) | Info | Masquée |
| Adresses `/i/<jeton>/` écrites dans le journal d'accès | Faible | Journal d'accès gunicorn désactivé |
| Malléabilité ECDSA : (r, n−s) était accepté par la vérification **hors ligne** (aucune donnée modifiable, rejeté en ligne) | Faible | Signatures « low-S » imposées à la création, côté serveur et dans le téléphone |

## Audit du 15 décembre 2026 : 9 failles trouvées dans mon propre code, toutes corrigées

Chaque faille a d'abord été **prouvée par une exploitation réelle**, puis corrigée, puis verrouillée
par un test de non-régression (`tests/test_security_regressions.py`).

| # | Faille | Gravité | Correction |
|---|---|---|---|
| I | **Prise de contrôle avec le seul mot de passe** : sur un compte dont le code de sécurité venait d'être réinitialisé (ou jamais configuré), quiconque connaissait le mot de passe pouvait enregistrer SON téléphone comme 2FA | **Haute** | La configuration d'un code exige un « ticket » : invitation d'inscription, ou lien unique « Nouveau code de sécurité » créé par un développeur (consommé au clic, pas à l'aperçu WhatsApp) |
| H | **Devinette du code 2FA sur la durée** : 6 essais / 5 min sans plafond = 1 728 codes par jour | Moyenne | Plafond de 20 essais ratés par 24 h (connexion bloquée, journalisée) |
| A | **Déconnexion forcée par un site piégé** : la récupération des jetons expirés créait une session même pour une demande venant d'un autre site, écrasant celle de la victime | Moyenne | Demandes d'un autre site : simple refus, rien n'est écrit |
| K | **Données lisibles dans la table des sessions** (seulement encodées par Django) : nom et numéro des parents, liens d'inscription, liens de réinitialisation | Moyenne | Tout ce qui est sensible est chiffré dans la session |
| B | **Jetons secrets écrits en clair** dans le journal de sécurité et les journaux du serveur (adresses `/i/…`, `/nouveau-mot-de-passe/…`) | Moyenne | Masquage systématique (`[jeton masqué]`) + filtre sur tous les journaux |
| D | **Changement du WhatsApp affiché au patron sans mot de passe** (session volée → l'administrateur écrit au pirate) | Moyenne | Mot de passe exigé pour modifier son profil |
| J | **Noms des enfants visibles via un lien désactivé** (ex. lien envoyé à la mauvaise personne) | Faible | Plus aucun nom affiché sur un lien désactivé ou expiré |
| C | **Remplissage de la base** par des envois sans jeton (une session + une ligne de journal à chaque fois) | Faible | Limité à 20 par IP et par 10 min |
| E | **Lien « mot de passe oublié » encore valable** après que la personne a changé elle-même son mot de passe | Faible | Les liens en attente sont annulés à chaque changement de mot de passe |

Correctifs mineurs associés : redirection correcte après jeton expiré sur la page de réinitialisation ;
`/healthz/` ne recalcule plus l'état des migrations à chaque appel (évitait une surcharge facile).

**Conséquence pratique** : un compte dont le code de sécurité n'était pas encore configuré doit
désormais recevoir un lien « Nouveau code de sécurité » (Compte administrateur / Équipe technique).

## Actions destructrices : double vérification

- **Vider un pèlerinage** : phrase « VIDER » + mot de passe + code de sécurité à 6 chiffres.
- **Vider toutes les données de test** : réservé au **développeur principal** ; 3 cases de
  compréhension, question (nombre exact d'enfants qui seront effacés), phrase à recopier,
  mot de passe + code de sécurité, puis confirmation finale.
- Un code n'est consommé que si toutes les autres réponses sont justes ; un code déjà utilisé
  est refusé. **3 échecs en 15 minutes = déconnexion** et blocage ; chaque tentative est journalisée.
- Effet : un pirate qui aurait volé une session ouverte (sans le mot de passe ni le téléphone)
  ne peut rien effacer.

## Correction d'une fiche

Le numéro des parents étant signé dans le QR code, une correction pourrait servir à détourner les
appels : elle exige donc mot de passe + code (3 échecs = déconnexion), elle est journalisée (champs
modifiés, sans les valeurs), le QR est re-signé avec la même référence, et l'ancien bracelet imprimé
est signalé « plus à jour » (statut distinct de « falsifié ») au lieu d'afficher les anciens numéros.

## Mot de passe oublié

Pas d'e-mail automatique (donc pas de lien envoyé à une boîte piratée) : un développeur habilité
génère un lien unique, valable 24 h, à transmettre par WhatsApp. Le lien n'est montré qu'une fois,
seule son empreinte est stockée, il ne peut pas servir à créer un compte, son utilisation ferme
toutes les sessions ouvertes du compte, et **le code de sécurité à 6 chiffres reste exigé** ensuite.
L'administrateur ne peut générer aucun lien. Le développeur principal passe par une commande
exécutée sur le serveur.

## Risques résiduels connus (à connaître, assumés ou à décider)

1. **Les informations du bracelet sont lisibles par qui scanne le bracelet.** C'est le principe
   même du système (permettre d'appeler la famille, même sans internet) : nom de l'enfant,
   paroisse, nom et numéro du parent. Quelqu'un qui a l'enfant devant lui peut donc obtenir le
   numéro des parents (risque d'arnaque du type « votre enfant est avec moi »). Atténuations :
   rien d'autre n'est exposé, les données sont effacées après l'événement, et l'on peut
   sensibiliser les parents. Le supprimer imposerait de renoncer au fonctionnement hors ligne.
2. **Adresse IP derrière Railway.** Le blocage anti-force-brute fait confiance au dernier élément
   de `X-Forwarded-For` ajouté par le proxy de Railway. À confirmer en production
   (sur ce banc de test, l'usurpation de cet en-tête est sans effet).
3. **Hameçonnage.** Un faux site imitant la page de connexion peut voler mot de passe *et* code
   à 6 chiffres s'ils sont saisis aussitôt. Toujours vérifier l'adresse du site.
4. **Accès au projet Railway = accès total** (variables, clés, base). Protéger ce compte par
   une double authentification forte. La variable `KIDLINK_2FA_PAUSE_UNTIL` (pause de la 2FA,
   7 jours maximum) ne doit servir qu'aux tests.
5. **Perte de la clé 2FA du développeur principal** : pas de récupération automatique prévue.
6. **« Rester connecté » (30 jours)** : si le téléphone de l'administrateur est volé déverrouillé,
   le voleur accède à son espace (gains, liens, inscrits) — mais jamais aux QR codes ni aux PDF.
   Parade : un développeur suspend le compte dans « Compte administrateur » (effet immédiat).
7. **Contrôle d'accès par vue** : l'administrateur pouvant ouvrir certaines pages de gestion,
   chaque adresse vérifie ses propres droits ; un test parcourt automatiquement toutes les
   adresses de la console avec le compte administrateur.
8. **Journal des scans** : un attaquant disposant de nombreuses adresses IP peut le faire grossir
   (limité à 60 requêtes par minute et par IP).

## Rejouer les tests

```bash
pip install -r requirements-dev.txt requests
pytest
bandit -r core config
pip-audit -r requirements.txt
# Campagne d'attaques : serveur HTTPS de test sur https://127.0.0.1:8443 + base PostgreSQL « kidlink »
python security/pentest.py
```

Ne lancez jamais `security/pentest.py` contre le site de production : il crée des comptes,
remet à zéro les compteurs anti-abus de la base locale et envoie des centaines de requêtes.
