# Démonstration pour l'entretien Huawei

## Pitch (40–60 secondes)

J'ai travaillé avec une assistance Codex sur un prototype d'audit automatisé de configurations réseau, complémentaire à mon stage de micro-segmentation. Il importe un fichier de configuration Huawei VRP ou Cisco IOS simulé et vérifie des contrôles ciblés du plan de gestion : SSH, authentification VTY, ACL, timeout, SNMP, HTTP, NTP et journalisation. Les résultats comportent des preuves, des recommandations et un score avec un taux de couverture distinct. L'outil ne se connecte pas aux équipements, et j'ai distingué les résultats vérifiés, les écarts et les preuves insuffisantes. Il reste un prototype de laboratoire à compléter par une validation sur équipement et des checks plus approfondis.

## Questions à maîtriser

- **Pourquoi UNKNOWN ?** Une configuration partielle ne permet pas de conclure. Je ne considère pas l'absence d'une commande comme preuve de conformité. Je distingue score des contrôles évalués et taux de couverture.
- **Quelle différence avec ton PFA ?** Le PFA modelait les communications et automatisait le filtrage. Ici, on analyse la configuration statique du plan de gestion et on produit des preuves d'audit.
- **Comment éviter de déclarer conforme une ACL permissive ?** MGMT-03 vérifie le lien ; MGMT-07 vérifie le contenu de certaines ACL IPv4 de base et détecte les permissions de toutes les sources. Je ne prétends pas simuler l'ordre des règles ni valider l'accès réel.
- **Comment fonctionne le parseur ?** On identifie les commandes top-level et les sections VTY indentées, puis chaque évaluateur examine son périmètre. Les différences de version et les commandes non reconnues restent des limites.
- **Pourquoi deux scores ?** Un taux élevé peut porter sur très peu de contrôles : la couverture montre la proportion applicable évaluée. Pass rate = PASS/(PASS+FAIL), couverture = (PASS+FAIL)/(PASS+FAIL+UNKNOWN).
- **Comment as-tu testé ?** Exécute les tests toi-même, puis compare les quatre exemples. L'exemple Huawei faible donne six FAIL et deux UNKNOWN ; celui amélioré répond à dix contrôles applicables du périmètre.
- **Comment sécuriser l'outil ?** Lecture seule, serveur lié à localhost, pas de scans ni de connexion aux équipements. Les rapports ne contiennent pas la configuration complète ; les preuves sont partiellement expurgées. Il faut toujours anonymiser les fichiers.
- **Est-ce conforme à ISO 27001 ?** Non. Le catalogue est un référentiel de démonstration. Un audit de conformité réel exige les exigences applicables, la collecte de preuves, les critères, l'évaluation et la validation.
- **Quelles perspectives ?** Parseur adapté à chaque modèle/version, analyse complète de l'ordre des ACL et IPv6, compteurs et flux réels en laboratoire, intégration avec inventaire/SIEM, politiques de contrôle, réévaluation et suivi des écarts.

## Démo v0.2 (3 minutes)
1. Auditer Huawei VRP weak : 25 % des contrôles évalués, couverture 80 %, 6 FAIL, 2 UNKNOWN. Déplier MGMT-07 et montrer que la référence à ACL 2000 ne suffit pas : une règle permet toutes les sources.
2. Exporter le plan de remédiation CSV et expliquer les priorités P1/P2/P3 (les UNKNOWN nécessitent des preuves avant toute correction).
3. Auditer Huawei VRP hardened : 100 % du référentiel de démonstration, 10 PASS, 1 N/A. Descendre dans Before / after comparison, charger Huawei VRP weak comme précédent et comparer : 6 écarts résolus, 0 régression et 2 preuves complétées.
4. Contrôle de régression optionnel : dans le modèle hardened, remplacer une occurrence de protocol inbound ssh par protocol inbound all ; le résultat passe à 90 %, avec un FAIL. Les scores changent par rapport à v0.1 parce qu'il existe maintenant 11 contrôles dont 10 applicables.

## Pitch anglais

I worked on an educational, read-only configuration security auditor with Codex assistance. It analyzes synthetic Huawei VRP and Cisco IOS-style configuration snapshots, checks management-plane and monitoring controls, and reports line-numbered evidence, deviations and recommendations. I explicitly separate unknown findings from passes and display both pass rate and evidence coverage. It is a lab prototype, not a production or certification tool.

Avant de le présenter, lance toi-même les exemples, lis le fichier audit.py et explore les tests. Adapte le pitch à ce que tu comprends réellement.
