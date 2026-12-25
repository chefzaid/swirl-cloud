"""French and German translations of the setup hub, applied where text reaches whiptail.

English stays the source and the default. `./install.sh --lang fr` or `--lang de`
(or SWIRL_CLOUD_LANG=fr|de) switches the hub to French or German. Text is
translated line by line: an exact match first, then the patterns for lines that
contain values. Untranslated lines stay in English, so a missing entry never
hides information.
"""
import os
import re

LANGUAGE = (os.environ.get("SWIRL_CLOUD_LANG") or "en").lower()[:2]


def set_language(language):
    """Also exported, so the installer engine and the verification report follow the hub."""
    global LANGUAGE
    LANGUAGE = (language or "en").lower()[:2]
    os.environ["SWIRL_CLOUD_LANG"] = LANGUAGE


FR = {
    # Buttons and frame
    "Yes": "Oui", "No": "Non", "Back": "Retour", "Quit": "Quitter", "Cancel": "Annuler",
    # Main menu
    "Choose a step. Answers are written only by Save or Install.":
        "Choisissez une étape. Les réponses ne sont écrites que par Enregistrer ou Installer.",
    "What gets installed and the current state": "Ce qui est installé et l'état actuel",
    "Check this host": "Vérifier ce serveur",
    "Configure: express (few questions)": "Configurer : express (quelques questions)",
    "Configure: advanced (every input by section)": "Configurer : avancé (tous les paramètres par section)",
    "Test credentials (Cloudflare, GitHub, Tailscale, SMTP)": "Tester les identifiants (Cloudflare, GitHub, Tailscale, SMTP)",
    "Review answers and problems": "Relire les réponses et les problèmes",
    "Save the input file": "Enregistrer le fichier de paramètres",
    "Plan: installed, missing or drifted stages and the next run":
        "Plan : étapes installées, manquantes ou divergentes et prochaine exécution",
    "Install or update the platform": "Installer ou mettre à jour la plateforme",
    "Add servers": "Ajouter des serveurs",
    "Import and deploy repositories (GitHub, or existing GitLab projects)":
        "Importer et déployer des dépôts (GitHub, ou projets GitLab existants)",
    "Deploy an application to int, uat or prod": "Déployer une application en int, uat ou prod",
    "Platform status and verification": "État et vérification de la plateforme",
    "Service links": "Liens des services",
    "Maintenance: backup, unseal, password rotation, audits, logs":
        "Maintenance : sauvegarde, descellement, rotation des mots de passe, audits, journaux",
    "Files, commands and guides": "Fichiers, commandes et guides",
    # Overview
    "Swirl Cloud turns this server into a private cloud:": "Swirl Cloud transforme ce serveur en cloud privé :",
    "Cluster     K3s, Longhorn storage, Traefik ingress, optional extra servers":
        "Cluster     K3s, stockage Longhorn, entrée Traefik, serveurs supplémentaires en option",
    "Security    Vault + External Secrets, Keycloak SSO, Cloudflare DNS/TLS/Access,":
        "Sécurité    Vault + External Secrets, SSO Keycloak, DNS/TLS/Access Cloudflare,",
    "host firewall, Fail2ban/CrowdSec on internet-exposed servers":
        "pare-feu hôte, Fail2ban/CrowdSec sur les serveurs exposés à Internet",
    "Data        PostgreSQL, Kafka, Redis and MongoDB shared by applications":
        "Données     PostgreSQL, Kafka, Redis et MongoDB partagés par les applications",
    "Delivery    GitLab with CI runners and registry, Argo CD, SonarQube":
        "Livraison   GitLab avec runners CI et registre, Argo CD, SonarQube",
    "Operations  Prometheus, Grafana, Elasticsearch/Kibana, Homepage portal,":
        "Exploitation Prometheus, Grafana, Elasticsearch/Kibana, portail Homepage,",
    "nightly backups (optionally encrypted in S3)": "sauvegardes nocturnes (chiffrées dans S3 en option)",
    'Business    Odoo ERP (scope "apps")': 'Gestion     ERP Odoo (périmètre "apps")',
    "Steps: Check this host -> Configure (express or advanced) -> Test credentials":
        "Étapes : Vérifier ce serveur -> Configurer (express ou avancé) -> Tester les identifiants",
    "-> Install. Answers are saved to the input file shown at the top; nothing":
        "-> Installer. Les réponses sont enregistrées dans le fichier indiqué en haut ; rien",
    "changes on the host until you choose Install.": "ne change sur le serveur avant de choisir Installer.",
    "Current state": "État actuel",
    "Files and commands": "Fichiers et commandes",
    "Guides": "Guides",
    # Sections
    "Identity": "Identité", "Repositories": "Dépôts", "Exposure and scope": "Exposition et périmètre",
    "Nodes": "Nœuds", "Storage": "Stockage", "Components": "Composants", "Backups": "Sauvegardes", "Email": "E-mail", "Public access": "Accès public",
    "Administrators": "Administrateurs",
    # Inputs
    "survives no disk or node loss": "ne résiste à la perte d'aucun disque ni nœud",
    "survives the loss of one node": "résiste à la perte d'un nœud",
    "survives the loss of two nodes": "résiste à la perte de deux nœuds",
    "Copies of each storage volume": "Copies de chaque volume de stockage",
    "Each extra copy stores the same data again. capacity: one copy, all disk space usable, "
    "but a lost disk or node loses its volumes (backups only). two-copies: about half the space, "
    "survives the loss of one node. three-copies: about a third, survives two; HA requires it. "
    "Empty: one copy per storage node, up to three.":
        "Chaque copie supplémentaire stocke à nouveau les mêmes données. capacity : une copie, tout l'espace "
        "disque est utilisable, mais un disque ou un nœud perdu perd ses volumes (seules les sauvegardes restent). "
        "two-copies : environ la moitié de l'espace, résiste à la perte d'un nœud. three-copies : environ un tiers, "
        "résiste à la perte de deux ; la haute disponibilité l'exige. Vide : une copie par nœud de stockage, "
        "jusqu'à trois.",
    "Company or organization display name": "Nom affiché de l'entreprise ou de l'organisation",
    "Shown in the portal, GitLab and Access; spaces and punctuation are allowed.":
        "Affiché dans le portail, GitLab et Access ; espaces et ponctuation autorisés.",
    "Public base domain for this cluster": "Domaine public de base de ce cluster",
    "For example example.com. Services use subdomains of it.":
        "Par exemple exemple.fr. Les services en utilisent des sous-domaines.",
    "Organization identifier (lowercase DNS label)": "Identifiant de l'organisation (libellé DNS en minuscules)",
    "Defaults to the first label of the public domain.": "Par défaut, le premier libellé du domaine public.",
    "Private service DNS zone": "Zone DNS privée des services",
    "Defaults to internal.<public domain>.": "Par défaut internal.<domaine public>.",
    "GitLab group path": "Chemin du groupe GitLab",
    "Defaults to the organization identifier.": "Par défaut, l'identifiant de l'organisation.",
    "GitLab group display name": "Nom affiché du groupe GitLab",
    "Defaults to the organization name.": "Par défaut, le nom de l'organisation.",
    "Platform GitLab project name": "Nom du projet GitLab de la plateforme",
    "Defaults to swirl-cloud.": "Par défaut swirl-cloud.",
    "Application SSO realm": "Royaume SSO des applications",
    "Shared TLS secret name": "Nom du secret TLS partagé",
    "SonarQube GitLab integration name": "Nom de l'intégration SonarQube GitLab",
    "Cloudflare Access identity provider name": "Nom du fournisseur d'identité Cloudflare Access",
    "Cloudflare Zero Trust team label": "Libellé de l'équipe Cloudflare Zero Trust",
    "Portal language": "Langue du portail",
    "Language for the staff portal and service descriptions (en, fr or de).":
        "Langue du portail personnel et des descriptions de services (en, fr ou de).",
    "Kubernetes name of this node": "Nom Kubernetes de ce nœud",
    "Defaults to the lowercase host name.": "Par défaut, le nom d'hôte en minuscules.",
    "Cluster GitOps repository URL (.git)": "URL du dépôt GitOps du cluster (.git)",
    "Import GitHub repositories into GitLab with two-way sync?":
        "Importer des dépôts GitHub dans GitLab avec synchronisation bidirectionnelle ?",
    "Repository source": "Source des dépôts",
    "GitLab projects to deploy (comma-separated)": "Projets GitLab à déployer (séparés par des virgules)",
    "GitHub username": "Nom d'utilisateur GitHub",
    "GitHub fine-grained personal access token": "Jeton d'accès personnel GitHub à granularité fine",
    "Repositories to import (comma-separated)": "Dépôts à importer (séparés par des virgules)",
    "Repositories to deploy: all, none, or comma-separated names":
        "Dépôts à déployer : all, none ou noms séparés par des virgules",
    "Deployment environments inventory file (optional)": "Fichier d'inventaire des environnements (facultatif)",
    "Is this server internet-exposed or local-only?": "Ce serveur est-il exposé à Internet ou uniquement local ?",
    "Deployment scope": "Périmètre du déploiement",
    "apps also installs Odoo in corp; infra omits it.": "apps installe aussi Odoo dans corp ; infra ne l'installe pas.",
    "Control-plane nodes including this host (1, 3, 5, ...)": "Nœuds du plan de contrôle, ce serveur compris (1, 3, 5, ...)",
    "Desired final count, including registered nodes; must be odd.":
        "Nombre final souhaité, nœuds enregistrés compris ; doit être impair.",
    "Total cluster nodes including control planes": "Nombre total de nœuds, plans de contrôle compris",
    "Allow control planes to run workloads?": "Autoriser les plans de contrôle à exécuter des charges ?",
    "Defaults to true without workers, otherwise false.": "Par défaut oui sans nœuds de travail, sinon non.",
    "Private node transport": "Transport privé entre nœuds",
    "SSH user for additional control planes": "Utilisateur SSH des plans de contrôle supplémentaires",
    "SSH user for workers": "Utilisateur SSH des nœuds de travail",
    "SSH port for additional control planes": "Port SSH des plans de contrôle supplémentaires",
    "SSH port for workers": "Port SSH des nœuds de travail",
    "SSH private key for additional control planes": "Clé privée SSH des plans de contrôle supplémentaires",
    "SSH private key for workers": "Clé privée SSH des nœuds de travail",
    "Monthly cost of this server for cost showback (optional)":
        "Coût mensuel de ce serveur pour la refacturation (facultatif)",
    "Rent, or purchase price spread over its service life plus hosting. Blank skips cost showback.":
        "Loyer, ou prix d'achat réparti sur la durée de vie plus l'hébergement. Vide : pas de refacturation.",
    "Currency of server costs (ISO 4217 code)": "Devise des coûts des serveurs (code ISO 4217)",
    "Activate the opt-in high-availability profile?": "Activer le profil de haute disponibilité ?",
    "Pods per node": "Pods par nœud",
    "Empty follows the sizing profile: 200 on large, else the K3s default of 110. At most 252 on a node's /24 pod range.":
        "Vide : suit le profil de dimensionnement, 200 avec large, sinon 110 par défaut dans K3s. "
        "252 au plus sur la plage de pods /24 d'un nœud.",
    "Install/upgrade system prerequisites?": "Installer ou mettre à jour les prérequis système ?",
    "Also install developer tools (Java 21, Maven, Docker)?": "Installer aussi les outils de développement (Java 21, Maven, Docker) ?",
    "Install or reinstall the K3s control plane?": "Installer ou réinstaller le plan de contrôle K3s ?",
    "Defaults to true only when K3s is not installed.": "Par défaut oui seulement si K3s n'est pas installé.",
    "Install/upgrade Longhorn storage?": "Installer ou mettre à jour le stockage Longhorn ?",
    "Install/upgrade the Traefik ingress controller?": "Installer ou mettre à jour le contrôleur d'entrée Traefik ?",
    "Install/upgrade Vault and External Secrets?": "Installer ou mettre à jour Vault et External Secrets ?",
    "Deploy/upgrade data stores (PostgreSQL, Kafka, Redis, MongoDB)?":
        "Déployer ou mettre à jour les bases de données (PostgreSQL, Kafka, Redis, MongoDB) ?",
    "Deploy/upgrade platform services?": "Déployer ou mettre à jour les services de la plateforme ?",
    "Install/upgrade Descheduler resources?": "Installer ou mettre à jour le Descheduler ?",
    "Install/upgrade Argo CD?": "Installer ou mettre à jour Argo CD ?",
    "Configure encrypted off-node backups?": "Configurer des sauvegardes chiffrées hors du serveur ?",
    "Off-node backup storage": "Stockage des sauvegardes hors du serveur",
    "s3: object storage. nfs: an NFS version 3 export, such as OVHcloud Backup Storage.":
        "s3 : stockage objet. nfs : un export NFS version 3, comme le Backup Storage d'OVHcloud.",
    "NFS export of the backup storage (host:/path)": "Export NFS du stockage de sauvegarde (hôte:/chemin)",
    "At OVHcloud ftpback-<zone>-<n>.ovh.net:/export/ftpbackup/<server name>, with NFS allowed for this server.":
        "Chez OVHcloud ftpback-<zone>-<n>.ovh.net:/export/ftpbackup/<nom du serveur>, avec NFS autorisé pour ce serveur.",
    "Folder of the encrypted repository on the export": "Dossier du dépôt chiffré sur l'export",
    "Shortest accepted encryption password": "Longueur minimale du mot de passe de chiffrement",
    "12 at least; under 16 is an accepted risk, as whoever holds the repository can guess offline.":
        "12 au moins ; en dessous de 16, c'est un risque accepté, car qui détient le dépôt peut deviner hors ligne.",
    "Also keep the recovery archives on this server?": "Garder aussi les archives de reprise sur ce serveur ?",
    "false keeps them only off-node, once each upload succeeds.":
        "false ne les garde que hors du serveur, une fois chaque envoi réussi.",
    "Daily backup start (HH:MM and time zone)": "Heure de la sauvegarde quotidienne (HH:MM et fuseau horaire)",
    "For example 06:00 Europe/Paris.": "Par exemple 06:00 Europe/Paris.",
    "Daily Longhorn volume backup (cron, UTC)": "Sauvegarde quotidienne des volumes Longhorn (cron, UTC)",
    "Volumes left out of the volume backup (namespace/claim, space-separated)":
        "Volumes exclus de la sauvegarde des volumes (espace de noms/demande, séparés par des espaces)",
    "Caches, logs, metrics and CI artifacts: a full backup of the rest stays under 30 minutes.":
        "Caches, journaux, métriques et artefacts de CI : une sauvegarde complète du reste tient en moins de 30 minutes.",
    "S3-compatible HTTPS endpoint": "Point d'accès HTTPS compatible S3",
    "S3 region": "Région S3", "Private backup bucket": "Bucket privé de sauvegarde",
    "S3 access-key ID": "Identifiant de clé d'accès S3", "S3 secret access key": "Clé d'accès secrète S3",
    "Recovery-archive encryption password (16+ characters)":
        "Mot de passe de chiffrement des archives de reprise (16 caractères ou plus)",
    "Keep a copy outside this cluster; restores need it.": "Gardez-en une copie hors de ce cluster ; les restaurations en ont besoin.",
    "Send platform email (alerts, password resets) through an SMTP relay?":
        "Envoyer les e-mails de la plateforme (alertes, réinitialisations de mot de passe) par un relais SMTP ?",
    "Alerts, Keycloak password resets, GitLab and Odoo use it; see docs/guides/platform-mail.md.":
        "Les alertes, les réinitialisations de mot de passe Keycloak, GitLab et Odoo l'utilisent ; voir docs/guides/platform-mail.md.",
    "SMTP relay host": "Serveur du relais SMTP", "For example smtp.example.com.": "Par exemple smtp.example.com.",
    "SMTP TLS mode": "Mode TLS SMTP",
    "ssl is implicit TLS (usually port 465); starttls usually uses port 587.":
        "ssl est le TLS implicite (en général port 465) ; starttls utilise en général le port 587.",
    "SMTP relay port": "Port du relais SMTP",
    "Defaults to 465 for ssl and 587 for starttls.": "Par défaut 465 pour ssl et 587 pour starttls.",
    "SMTP username": "Identifiant SMTP", "SMTP password or API key": "Mot de passe SMTP ou clé d'API",
    "Sender address": "Adresse d'expéditeur",
    "Defaults to cloud@<public domain>; the relay must accept it as a sender.":
        "Par défaut cloud@<domaine public> ; le relais doit l'accepter comme expéditeur.",
    "Sender display name": "Nom d'expéditeur affiché", "Defaults to '<organization> Cloud'.": "Par défaut « <organisation> Cloud ».",
    "Alert recipients (comma-separated)": "Destinataires des alertes (séparés par des virgules)",
    "Critical and warning alerts are emailed here; defaults to the platform administrator's email.":
        "Les alertes critiques et d'avertissement y sont envoyées ; par défaut l'e-mail de l'administrateur de la plateforme.",
    "Configure Cloudflare public DNS, TLS and Access?": "Configurer le DNS public, le TLS et Access de Cloudflare ?",
    "Where should the HTTPS certificate come from?": "D'où doit venir le certificat HTTPS ?",
    "Defaults to cloudflare with Cloudflare, acme (Let's Encrypt, renewed automatically) for other internet-exposed servers, "
    "and self-signed for local ones.": "Par défaut cloudflare avec Cloudflare, acme (Let's Encrypt, renouvelé automatiquement) "
    "pour les autres serveurs exposés à Internet, et self-signed pour les serveurs locaux.",
    "ACME directory URL": "URL du répertoire ACME",
    "Empty is Let's Encrypt; use its staging directory for test installations.":
        "Vide : Let's Encrypt ; son répertoire de test (staging) pour les installations d'essai.",
    "Email for the certificate authority's notices (optional)": "E-mail pour les avis de l'autorité de certification (facultatif)",
    "Defaults to true for internet-exposed servers.": "Par défaut oui pour les serveurs exposés à Internet.",
    "Cloudflare User API Token (cfut_...)": "Jeton d'API utilisateur Cloudflare (cfut_...)",
    "Protect administration hosts with Cloudflare Access?": "Protéger les sites d'administration avec Cloudflare Access ?",
    "Emails allowed into administration UIs (space-separated)":
        "Adresses e-mail autorisées sur les interfaces d'administration (séparées par des espaces)",
    "Platform administrator login (username or email)": "Identifiant de l'administrateur de la plateforme (nom ou e-mail)",
    "Platform administrator password": "Mot de passe de l'administrateur de la plateforme",
    "12+ characters with lowercase, uppercase, digit and symbol.":
        "12 caractères ou plus avec minuscule, majuscule, chiffre et symbole.",
    "Use one password for all local infrastructure superusers?":
        "Utiliser un seul mot de passe pour tous les super-utilisateurs locaux ?",
    "Local infrastructure administrator password": "Mot de passe administrateur local de l'infrastructure",
    # Express, advanced, review, install
    "Express asks only what a default installation needs. Change anything later under Advanced.":
        "Le mode express ne pose que les questions d'une installation par défaut. Modifiez le reste dans Avancé.",
    "Express configuration complete.": "Configuration express terminée.",
    "Next: Test credentials, then Install.": "Ensuite : tester les identifiants, puis installer.",
    "Each section walks every input that applies to your answers.":
        "Chaque section parcourt les paramètres qui s'appliquent à vos réponses.",
    "No problems found.": "Aucun problème trouvé.",
    "Fix these first (Review lists them too):": "Corrigez d'abord ceci (également listé dans Relire) :",
    "Still missing or invalid:": "Encore manquant ou invalide :",
    "Install anyway?": "Installer quand même ?",
    "Install or update the platform now?": "Installer ou mettre à jour la plateforme maintenant ?",
    "This changes this host: packages, firewall, K3s and every selected platform service. A first installation takes "
    "30-60 minutes. Reruns keep existing data.":
        "Cela modifie ce serveur : paquets, pare-feu, K3s et chaque service sélectionné. Une première installation "
        "prend 30 à 60 minutes. Les réexécutions conservent les données.",
    "Installation complete and verified.": "Installation terminée et vérifiée.",
    "Installation finished, but verification found problems:": "Installation terminée, mais la vérification a trouvé des problèmes :",
    "What the next run will do": "Ce que fera la prochaine exécution",
    "Leave empty to keep the current value.": "Laissez vide pour garder la valeur actuelle.",
    "Leave empty for the default.": "Laissez vide pour la valeur par défaut.",
    "This host has blocking problems:": "Ce serveur a des problèmes bloquants :",
    "Type the value": "Saisir la valeur",
    "Read it from a protected file (keeps it out of the input file)":
        "La lire depuis un fichier protégé (hors du fichier de paramètres)",
    "Generate a strong password": "Générer un mot de passe robuste",
    "One line, owned by you, mode 600.": "Une ligne, vous appartenant, mode 600.",
    "Record it in your password manager now. It is saved in the input file and not shown again.":
        "Enregistrez-le maintenant dans votre gestionnaire de mots de passe. Il est sauvegardé dans le fichier et ne sera plus affiché.",
    "The values do not match. Try again.": "Les valeurs ne correspondent pas. Réessayez.",
    "a path is required": "un chemin est requis",
    "Add more servers to this cluster during installation?": "Ajouter d'autres serveurs à ce cluster pendant l'installation ?",
    "Choose No for one server; you can add servers later from the main menu.":
        "Choisissez Non pour un seul serveur ; vous pourrez en ajouter depuis le menu principal.",
    "Save your answers before quitting?": "Enregistrer vos réponses avant de quitter ?",
    "The platform is not installed on this host yet.": "La plateforme n'est pas encore installée sur ce serveur.",
    "Install the platform first; repositories are imported into its GitLab.":
        "Installez d'abord la plateforme ; les dépôts sont importés dans son GitLab.",
    "Install the platform on this server first; it enrolls the new servers.":
        "Installez d'abord la plateforme sur ce serveur ; il inscrit les nouveaux serveurs.",
    "Role of this machine": "Rôle de cette machine",
    "Enroll new control planes from this server over SSH": "Inscrire de nouveaux plans de contrôle depuis ce serveur par SSH",
    "Enroll new workers from this server over SSH": "Inscrire de nouveaux nœuds de travail depuis ce serveur par SSH",
    "Join THIS machine to an existing cluster": "Joindre CETTE machine à un cluster existant",
    "Host checks": "Vérifications du serveur", "Credential checks": "Vérification des identifiants",
    # Deploy
    "Current deployments": "Déploiements actuels",
    "What to deploy": "Que déployer",
    "No environment-aware applications are registered yet.": "Aucune application multi-environnement n'est encore enregistrée.",
    "Branch or tag to build and deploy (empty: default branch)":
        "Branche ou étiquette à construire et déployer (vide : branche par défaut)",
    "Release version to promote (for example 1.2.3)": "Version publiée à promouvoir (par exemple 1.2.3)",
    "Publish a new release from the default branch": "Publier une nouvelle version depuis la branche par défaut",
    "Promote an existing release version": "Promouvoir une version existante",
    "The release gate is waiting for approval in GitLab; the log shows its link.":
        "La validation de version attend une approbation dans GitLab ; le journal en donne le lien.",
    "The cluster API is not reachable from this account yet.": "L'API du cluster n'est pas encore joignable depuis ce compte.",
    "Sign in with the platform administrator login.": "Connectez-vous avec l'identifiant administrateur de la plateforme.",
    "Other environments": "Autres environnements",
    # Maintenance
    "Maintenance": "Maintenance",
    "Run the recovery backup now": "Lancer la sauvegarde de reprise maintenant",
    "Unseal Vault now": "Desceller Vault maintenant",
    "Apply Kubernetes API audit logging now (restarts K3s)": "Activer maintenant l'audit de l'API Kubernetes (redémarre K3s)",
    "Rotate local infrastructure administrator passwords": "Renouveler les mots de passe administrateur locaux",
    "Audit cluster hosts with Lynis": "Auditer les serveurs du cluster avec Lynis",
    "Validate rendered profiles against the API server": "Valider les profils générés auprès du serveur d'API",
    "Failed host maintenance units": "Unités de maintenance en échec",
    "Earlier run logs": "Journaux des exécutions précédentes",
    "Create a support bundle (secrets redacted)": "Créer une archive de support (secrets masqués)",
    "Compliance report and evidence pack": "Rapport de conformité et dossier de preuves",
    "Access review sheet (who has access to what)": "Revue des accès (qui a accès à quoi)",
    "Record this server's monthly cost (cost showback)": "Enregistrer le coût mensuel de ce serveur (refacturation)",
    "Export the encrypted recovery kit": "Exporter le kit de reprise chiffré",
    "Verify a recovery kit against the current keys": "Vérifier un kit de reprise avec les clés actuelles",
    "Install the API audit policy and restart K3s if needed?":
        "Installer la politique d'audit de l'API et redémarrer K3s si nécessaire ?",
    "The Kubernetes API is unavailable for about a minute; running workloads keep running. Prefer a maintenance window "
    "on single-server clusters.":
        "L'API Kubernetes est indisponible environ une minute ; les charges en cours continuent. Préférez une fenêtre "
        "de maintenance sur un cluster à un seul serveur.",
    "Restart K3s": "Redémarrer K3s",
    "Separate keys": "Séparer les clés", "Keep in archives": "Garder dans les archives",
    "Path of the recovery kit to verify": "Chemin du kit de reprise à vérifier",
    "Currency (ISO 4217 code)": "Devise (code ISO 4217)",
    "Where the price comes from, for example the offer or invoice (optional)":
        "Origine du prix, par exemple l'offre ou la facture (facultatif)",
    "No run logs yet.": "Aucun journal d'exécution pour l'instant.",
    "Run logs (newest first)": "Journaux d'exécution (plus récents d'abord)",
    "Support bundle written:": "Archive de support écrite :",
    "The support bundle failed:": "L'archive de support a échoué :",
    "Failed swirl-cloud units:": "Unités swirl-cloud en échec :",
    "Unattended reruns:": "Réexécutions sans intervention :",
    # Checks
    "Operating system": "Système d'exploitation", "Architecture": "Architecture", "CPU": "Processeur",
    "Memory": "Mémoire", "Free disk": "Disque libre", "Internet egress": "Accès sortant à Internet",
    "Cloudflare token": "Jeton Cloudflare", "GitHub token": "Jeton GitHub", "Tailscale token": "Jeton Tailscale",
    "OVHcloud API keys": "Clés d'API OVHcloud", "S3 backup keys": "Clés S3 de sauvegarde",
    "downloads are reachable": "les téléchargements sont joignables",
    "80, 443 and 6443 are free": "80, 443 et 6443 sont libres",
    "no Cloudflare, GitHub, Tailscale or SMTP credentials entered yet": "aucun identifiant Cloudflare, GitHub, Tailscale ou SMTP saisi",
    "can list tailnet devices": "peut lister les appareils du tailnet",
    "accessible with admin rights": "accessible avec les droits d'administration",
}

# Lines that contain values: (English pattern, French template).
PATTERNS = [
    (r"Swirl Cloud setup  \|  (.+)", r"Installation Swirl Cloud  |  \1"),
    (r"(\s*)K3s on this host:  installed", r"\1K3s sur ce serveur :  installé"),
    (r"(\s*)K3s on this host:  not installed", r"\1K3s sur ce serveur :  non installé"),
    (r"(\s*)Cluster nodes:     (.*)", r"\1Nœuds du cluster :   \2"),
    (r"(\s*)Input file:        (.*) \(saved\)", r"\1Fichier :           \2 (enregistré)"),
    (r"(\s*)Input file:        (.*) \(not saved yet\)", r"\1Fichier :           \2 (pas encore enregistré)"),
    (r"(\s*)Answers:           (.*)", r"\1Réponses :          \2"),
    (r"(\s*)Open problems:     (.*)", r"\1Problèmes ouverts : \2"),
    (r"Saved and validated (.+)\.", r"\1 enregistré et validé."),
    (r"Saved (.+), but the installer rejected it:", r"\1 enregistré, mais l'installateur l'a refusé :"),
    (r"The installation stopped \(exit code (\d+)\)\. Last lines:", r"L'installation s'est arrêtée (code \1). Dernières lignes :"),
    (r"Full log: (.+)", r"Journal complet : \1"),
    (r"Enrollment stopped \(exit code (\d+)\)\. Last lines:", r"L'inscription s'est arrêtée (code \1). Dernières lignes :"),
    (r"Repository import stopped \(exit code (\d+)\)\. Last lines:", r"L'import des dépôts s'est arrêté (code \1). Dernières lignes :"),
    (r"The deployment did not complete \(exit code (\d+)\)\. Last lines:", r"Le déploiement n'a pas abouti (code \1). Dernières lignes :"),
    (r"(.+) finished with exit code (\d+)\.", r"\1 terminé avec le code \2."),
    (r"(.+) is not installed on this host\.", r"\1 n'est pas installé sur ce serveur."),
    (r"Environment for (.+)", r"Environnement pour \1"),
    (r"Deploy (.+) to (.+)", r"Déployer \1 vers \2"),
    (r"Portal: (.+)", r"Portail : \1"),
    (r"(\d+) cores \((\d+)\+ recommended\)", r"\1 cœurs (\2 ou plus recommandés)"),
    (r"(\d+) GiB \((\d+)\+ GiB recommended for every platform service\)", r"\1 Gio (\2 Gio ou plus recommandés pour tous les services)"),
    (r"(\d+) GiB under /var/lib \((\d+)\+ GiB recommended\)", r"\1 Gio sous /var/lib (\2 Gio ou plus recommandés)"),
    (r"(.+): tested on (.+) only; the installer refuses it unless you choose Install anyway \(--allow-untested-system\)",
     r"\1 : testé sur \2 uniquement ; l'installateur le refuse sauf si vous choisissez Installer quand même (--allow-untested-system)"),
    (r"authenticates as (.+)", r"authentifié en tant que \1"),
    (r"not accepted \(HTTP (\d+)\)", r"refusé (HTTP \1)"),
    (r"Rotation stopped \(exit code (\d+)\); rerun resumes with START_AT\. Last lines:",
     r"Rotation arrêtée (code \1) ; relancer reprend avec START_AT. Dernières lignes :"),
    (r"Path of the file holding (.+)\.", r"Chemin du fichier contenant \1."),
    (r"about (\d+) GiB for data, survives no disk or node loss",
     r"environ \1 Gio de données, ne résiste à la perte d'aucun disque ni nœud"),
    (r"about (\d+) GiB for data, survives the loss of one node", r"environ \1 Gio de données, résiste à la perte d'un nœud"),
    (r"about (\d+) GiB for data, survives the loss of two nodes", r"environ \1 Gio de données, résiste à la perte de deux nœuds"),
]
COMPILED = [(re.compile(pattern + r"\Z"), template) for pattern, template in PATTERNS]

DE = {
    # Buttons and frame
    "Yes": "Ja", "No": "Nein", "Back": "Zurück", "Quit": "Beenden", "Cancel": "Abbrechen",
    # Main menu
    "Choose a step. Answers are written only by Save or Install.":
        "Wählen Sie einen Schritt. Antworten werden erst beim Speichern oder Installieren geschrieben.",
    "What gets installed and the current state": "Was installiert wird und der aktuelle Zustand",
    "Check this host": "Diesen Server prüfen",
    "Configure: express (few questions)": "Konfigurieren: Express (wenige Fragen)",
    "Configure: advanced (every input by section)": "Konfigurieren: Erweitert (alle Eingaben nach Bereich)",
    "Test credentials (Cloudflare, GitHub, Tailscale, SMTP)": "Zugangsdaten testen (Cloudflare, GitHub, Tailscale, SMTP)",
    "Review answers and problems": "Antworten und Probleme prüfen",
    "Save the input file": "Eingabedatei speichern",
    "Plan: installed, missing or drifted stages and the next run":
        "Plan: installierte, fehlende oder abweichende Phasen und nächster Lauf",
    "Install or update the platform": "Plattform installieren oder aktualisieren",
    "Add servers": "Server hinzufügen",
    "Import and deploy repositories (GitHub, or existing GitLab projects)":
        "Repositories importieren und bereitstellen (GitHub oder bestehende GitLab-Projekte)",
    "Deploy an application to int, uat or prod": "Anwendung in int, uat oder prod bereitstellen",
    "Platform status and verification": "Plattformstatus und Prüfung",
    "Service links": "Dienst-Links",
    "Maintenance: backup, unseal, password rotation, audits, logs":
        "Wartung: Sicherung, Entsiegeln, Passwortrotation, Audits, Protokolle",
    "Files, commands and guides": "Dateien, Befehle und Anleitungen",
    # Overview
    "Swirl Cloud turns this server into a private cloud:": "Swirl Cloud macht diesen Server zu einer Private Cloud:",
    "Cluster     K3s, Longhorn storage, Traefik ingress, optional extra servers":
        "Cluster     K3s, Longhorn-Speicher, Traefik-Ingress, optional weitere Server",
    "Security    Vault + External Secrets, Keycloak SSO, Cloudflare DNS/TLS/Access,":
        "Sicherheit  Vault + External Secrets, Keycloak SSO, Cloudflare DNS/TLS/Access,",
    "host firewall, Fail2ban/CrowdSec on internet-exposed servers":
        "Host-Firewall, Fail2ban/CrowdSec auf öffentlich erreichbaren Servern",
    "Data        PostgreSQL, Kafka, Redis and MongoDB shared by applications":
        "Daten       PostgreSQL, Kafka, Redis und MongoDB gemeinsam für Anwendungen",
    "Delivery    GitLab with CI runners and registry, Argo CD, SonarQube":
        "Auslieferung GitLab mit CI-Runnern und Registry, Argo CD, SonarQube",
    "Operations  Prometheus, Grafana, Elasticsearch/Kibana, Homepage portal,":
        "Betrieb     Prometheus, Grafana, Elasticsearch/Kibana, Homepage-Portal,",
    "nightly backups (optionally encrypted in S3)": "nächtliche Sicherungen (optional verschlüsselt in S3)",
    'Business    Odoo ERP (scope "apps")': 'Geschäft    Odoo ERP (Umfang "apps")',
    "Steps: Check this host -> Configure (express or advanced) -> Test credentials":
        "Schritte: Diesen Server prüfen -> Konfigurieren (Express oder Erweitert) -> Zugangsdaten testen",
    "-> Install. Answers are saved to the input file shown at the top; nothing":
        "-> Installieren. Antworten werden in der oben angezeigten Eingabedatei gespeichert; nichts",
    "changes on the host until you choose Install.": "ändert sich auf dem Server, bis Sie Installieren wählen.",
    "Current state": "Aktueller Zustand",
    "Files and commands": "Dateien und Befehle",
    "Guides": "Anleitungen",
    # Sections
    "Identity": "Identität", "Repositories": "Repositories", "Exposure and scope": "Erreichbarkeit und Umfang",
    "Nodes": "Knoten", "Storage": "Speicher", "Components": "Komponenten", "Backups": "Sicherungen", "Email": "E-Mail", "Public access": "Öffentlicher Zugang",
    "Administrators": "Administratoren",
    # Inputs
    "survives no disk or node loss": "übersteht keinen Festplatten- oder Knotenausfall",
    "survives the loss of one node": "übersteht den Ausfall eines Knotens",
    "survives the loss of two nodes": "übersteht den Ausfall von zwei Knoten",
    "Copies of each storage volume": "Kopien jedes Speicher-Volumes",
    "Each extra copy stores the same data again. capacity: one copy, all disk space usable, "
    "but a lost disk or node loses its volumes (backups only). two-copies: about half the space, "
    "survives the loss of one node. three-copies: about a third, survives two; HA requires it. "
    "Empty: one copy per storage node, up to three.":
        "Jede zusätzliche Kopie speichert dieselben Daten erneut. capacity: eine Kopie, voller Speicherplatz "
        "nutzbar, aber ein Festplatten- oder Knotenverlust verliert die Volumes (nur Sicherungen bleiben). "
        "two-copies: etwa halber Platz, übersteht den Ausfall eines Knotens. three-copies: etwa ein Drittel, "
        "übersteht zwei Ausfälle; HA erfordert dies. Leer: eine Kopie pro Speicherknoten, bis zu drei.",
    "Company or organization display name": "Anzeigename des Unternehmens oder der Organisation",
    "Shown in the portal, GitLab and Access; spaces and punctuation are allowed.":
        "Wird im Portal, in GitLab und in Access angezeigt; Leerzeichen und Satzzeichen sind zulässig.",
    "Public base domain for this cluster": "Öffentliche Basisdomain für diesen Cluster",
    "For example example.com. Services use subdomains of it.":
        "Zum Beispiel beispiel.de. Dienste nutzen Subdomains davon.",
    "Organization identifier (lowercase DNS label)": "Organisationskennung (DNS-Label in Kleinbuchstaben)",
    "Defaults to the first label of the public domain.": "Standardmäßig der erste Teil der öffentlichen Domain.",
    "Private service DNS zone": "Private DNS-Zone für interne Dienste",
    "Defaults to internal.<public domain>.": "Standardmäßig internal.<öffentliche Domain>.",
    "GitLab group path": "GitLab-Gruppenpfad",
    "Defaults to the organization identifier.": "Standardmäßig die Organisationskennung.",
    "GitLab group display name": "Anzeigename der GitLab-Gruppe",
    "Defaults to the organization name.": "Standardmäßig der Organisationsname.",
    "Platform GitLab project name": "GitLab-Projektname der Plattform",
    "Defaults to swirl-cloud.": "Standardmäßig swirl-cloud.",
    "Application SSO realm": "SSO-Realm für Anwendungen",
    "Shared TLS secret name": "Name des gemeinsamen TLS-Secrets",
    "SonarQube GitLab integration name": "Name der SonarQube-GitLab-Integration",
    "Cloudflare Access identity provider name": "Name des Cloudflare-Access-Identitätsanbieters",
    "Cloudflare Zero Trust team label": "Cloudflare-Zero-Trust-Teamkennung",
    "Portal language": "Portalsprache",
    "Language for the staff portal and service descriptions (en, fr or de).":
        "Sprache für das Mitarbeiterportal und die Dienstbeschreibungen (en, fr oder de).",
    "Kubernetes name of this node": "Kubernetes-Name dieses Knotens",
    "Defaults to the lowercase host name.": "Standardmäßig der Hostname in Kleinbuchstaben.",
    "Cluster GitOps repository URL (.git)": "GitOps-Repository-URL des Clusters (.git)",
    "Import GitHub repositories into GitLab with two-way sync?":
        "GitHub-Repositories mit bidirektionaler Synchronisation in GitLab importieren?",
    "Repository source": "Repository-Quelle",
    "GitLab projects to deploy (comma-separated)": "Bereitzustellende GitLab-Projekte (kommagetrennt)",
    "GitHub username": "GitHub-Benutzername",
    "GitHub fine-grained personal access token": "Feingranulares persönliches GitHub-Zugriffstoken",
    "Repositories to import (comma-separated)": "Zu importierende Repositories (kommagetrennt)",
    "Repositories to deploy: all, none, or comma-separated names":
        "Bereitzustellende Repositories: all, none oder kommagetrennte Namen",
    "Deployment environments inventory file (optional)": "Inventardatei der Bereitstellungsumgebungen (optional)",
    "Is this server internet-exposed or local-only?": "Ist dieser Server öffentlich im Internet oder nur lokal erreichbar?",
    "Deployment scope": "Bereitstellungsumfang",
    "apps also installs Odoo in corp; infra omits it.": "apps installiert zusätzlich Odoo in corp; infra lässt es weg.",
    "Control-plane nodes including this host (1, 3, 5, ...)": "Control-Plane-Knoten einschließlich dieses Hosts (1, 3, 5, ...)",
    "Desired final count, including registered nodes; must be odd.":
        "Gewünschte Endanzahl einschließlich registrierter Knoten; muss ungerade sein.",
    "Total cluster nodes including control planes": "Gesamtzahl der Cluster-Knoten einschließlich Control Planes",
    "Allow control planes to run workloads?": "Dürfen Control-Plane-Knoten Workloads ausführen?",
    "Defaults to true without workers, otherwise false.": "Standardmäßig true ohne Worker-Knoten, sonst false.",
    "Private node transport": "Privater Knotentransport",
    "SSH user for additional control planes": "SSH-Benutzer für zusätzliche Control Planes",
    "SSH user for workers": "SSH-Benutzer für Worker-Knoten",
    "SSH port for additional control planes": "SSH-Port für zusätzliche Control Planes",
    "SSH port for workers": "SSH-Port für Worker-Knoten",
    "SSH private key for additional control planes": "Privater SSH-Schlüssel für zusätzliche Control Planes",
    "SSH private key for workers": "Privater SSH-Schlüssel für Worker-Knoten",
    "Monthly cost of this server for cost showback (optional)":
        "Monatliche Kosten dieses Servers für die Kostenzuordnung (optional)",
    "Rent, or purchase price spread over its service life plus hosting. Blank skips cost showback.":
        "Miete oder Kaufpreis auf die Nutzungsdauer verteilt plus Hosting. Leer überspringt die Kostenzuordnung.",
    "Currency of server costs (ISO 4217 code)": "Währung der Serverkosten (ISO-4217-Code)",
    "Activate the opt-in high-availability profile?": "Das optionale Hochverfügbarkeitsprofil aktivieren?",
    "Pods per node": "Pods pro Knoten",
    "Empty follows the sizing profile: 200 on large, else the K3s default of 110. At most 252 on a node's /24 pod range.":
        "Leer folgt dem Größenprofil: 200 bei large, sonst K3s-Standard 110. Maximal 252 im /24-Pod-Netz eines Knotens.",
    "Install/upgrade system prerequisites?": "Systemvoraussetzungen installieren/aktualisieren?",
    "Also install developer tools (Java 21, Maven, Docker)?": "Auch Entwicklerwerkzeuge installieren (Java 21, Maven, Docker)?",
    "Install or reinstall the K3s control plane?": "K3s-Control-Plane installieren oder neu installieren?",
    "Defaults to true only when K3s is not installed.": "Standardmäßig nur true, wenn K3s noch nicht installiert ist.",
    "Install/upgrade Longhorn storage?": "Longhorn-Speicher installieren/aktualisieren?",
    "Install/upgrade the Traefik ingress controller?": "Traefik-Ingress-Controller installieren/aktualisieren?",
    "Install/upgrade Vault and External Secrets?": "Vault und External Secrets installieren/aktualisieren?",
    "Deploy/upgrade data stores (PostgreSQL, Kafka, Redis, MongoDB)?":
        "Datenspeicher bereitstellen/aktualisieren (PostgreSQL, Kafka, Redis, MongoDB)?",
    "Deploy/upgrade platform services?": "Plattformdienste bereitstellen/aktualisieren?",
    "Install/upgrade Descheduler resources?": "Descheduler-Ressourcen installieren/aktualisieren?",
    "Install/upgrade Argo CD?": "Argo CD installieren/aktualisieren?",
    "Configure encrypted off-node backups?": "Verschlüsselte Off-Node-Sicherungen konfigurieren?",
    "Off-node backup storage": "Externer Sicherungsspeicher",
    "s3: object storage. nfs: an NFS version 3 export, such as OVHcloud Backup Storage.":
        "s3: Objektspeicher. nfs: ein NFSv3-Export wie OVHcloud Backup Storage.",
    "NFS export of the backup storage (host:/path)": "NFS-Export des Sicherungsspeichers (Host:/Pfad)",
    "At OVHcloud ftpback-<zone>-<n>.ovh.net:/export/ftpbackup/<server name>, with NFS allowed for this server.":
        "Bei OVHcloud ftpback-<zone>-<n>.ovh.net:/export/ftpbackup/<Servername>, mit freigegebenem NFS für diesen Server.",
    "Folder of the encrypted repository on the export": "Ordner des verschlüsselten Repositorys auf dem Export",
    "Shortest accepted encryption password": "Mindestlänge des Verschlüsselungspassworts",
    "12 at least; under 16 is an accepted risk, as whoever holds the repository can guess offline.":
        "Mindestens 12; unter 16 ist ein akzeptiertes Risiko, da jeder Besitzer des Repositorys offline raten kann.",
    "Also keep the recovery archives on this server?": "Wiederherstellungsarchive auch auf diesem Server behalten?",
    "false keeps them only off-node, once each upload succeeds.":
        "false behält sie nach jedem erfolgreichen Upload ausschließlich extern.",
    "Daily backup start (HH:MM and time zone)": "Täglicher Sicherungsstart (HH:MM und Zeitzone)",
    "For example 06:00 Europe/Paris.": "Zum Beispiel 06:00 Europe/Berlin.",
    "Daily Longhorn volume backup (cron, UTC)": "Tägliche Longhorn-Volume-Sicherung (Cron, UTC)",
    "Volumes left out of the volume backup (namespace/claim, space-separated)":
        "Von der Volume-Sicherung ausgeschlossene Volumes (Namespace/Claim, leerzeichengetrennt)",
    "Caches, logs, metrics and CI artifacts: a full backup of the rest stays under 30 minutes.":
        "Caches, Protokolle, Metriken und CI-Artefakte: eine Vollsicherung des Rests bleibt unter 30 Minuten.",
    "S3-compatible HTTPS endpoint": "S3-kompatibler HTTPS-Endpunkt",
    "S3 region": "S3-Region", "Private backup bucket": "Privater Sicherungs-Bucket",
    "S3 access-key ID": "S3-Access-Key-ID", "S3 secret access key": "Geheimer S3-Zugriffsschlüssel",
    "Recovery-archive encryption password (16+ characters)":
        "Verschlüsselungspasswort für Wiederherstellungsarchive (mindestens 16 Zeichen)",
    "Keep a copy outside this cluster; restores need it.": "Bewahren Sie eine Kopie außerhalb dieses Clusters auf; Wiederherstellungen benötigen sie.",
    "Send platform email (alerts, password resets) through an SMTP relay?":
        "Plattform-E-Mails (Warnungen, Passwort-Resets) über ein SMTP-Relay senden?",
    "Alerts, Keycloak password resets, GitLab and Odoo use it; see docs/guides/platform-mail.md.":
        "Warnungen, Keycloak-Passwort-Resets, GitLab und Odoo nutzen es; siehe docs/guides/platform-mail.md.",
    "SMTP relay host": "SMTP-Relay-Host", "For example smtp.example.com.": "Zum Beispiel smtp.beispiel.de.",
    "SMTP TLS mode": "SMTP-TLS-Modus",
    "ssl is implicit TLS (usually port 465); starttls usually uses port 587.":
        "ssl ist implizites TLS (meist Port 465); starttls nutzt meist Port 587.",
    "SMTP relay port": "SMTP-Relay-Port",
    "Defaults to 465 for ssl and 587 for starttls.": "Standardmäßig 465 für ssl und 587 für starttls.",
    "SMTP username": "SMTP-Benutzername", "SMTP password or API key": "SMTP-Passwort oder API-Schlüssel",
    "Sender address": "Absenderadresse",
    "Defaults to cloud@<public domain>; the relay must accept it as a sender.":
        "Standardmäßig cloud@<öffentliche Domain>; das Relay muss diese Adresse als Absender akzeptieren.",
    "Sender display name": "Absender-Anzeigename", "Defaults to '<organization> Cloud'.": "Standardmäßig '<Organisation> Cloud'.",
    "Alert recipients (comma-separated)": "Warnungsempfänger (kommagetrennt)",
    "Critical and warning alerts are emailed here; defaults to the platform administrator's email.":
        "Kritische Warnungen und Hinweise werden hierhin gesendet; standardmäßig an den Plattform-Administrator.",
    "Configure Cloudflare public DNS, TLS and Access?": "Öffentliches Cloudflare-DNS, TLS und Access konfigurieren?",
    "Where should the HTTPS certificate come from?": "Woher soll das HTTPS-Zertifikat stammen?",
    "Defaults to cloudflare with Cloudflare, acme (Let's Encrypt, renewed automatically) for other internet-exposed servers, "
    "and self-signed for local ones.": "Standardmäßig cloudflare mit Cloudflare, acme (Let's Encrypt, automatisch erneuert) "
    "für andere öffentlich erreichbare Server und self-signed für lokale Server.",
    "ACME directory URL": "ACME-Verzeichnis-URL",
    "Empty is Let's Encrypt; use its staging directory for test installations.":
        "Leer bedeutet Let's Encrypt; für Testinstallationen das Staging-Verzeichnis nutzen.",
    "Email for the certificate authority's notices (optional)": "E-Mail für Hinweise der Zertifizierungsstelle (optional)",
    "Defaults to true for internet-exposed servers.": "Standardmäßig true für öffentlich erreichbare Server.",
    "Cloudflare User API Token (cfut_...)": "Cloudflare-Benutzer-API-Token (cfut_...)",
    "Protect administration hosts with Cloudflare Access?": "Administrations-Hosts mit Cloudflare Access schützen?",
    "Emails allowed into administration UIs (space-separated)":
        "Für Administrationsoberflächen zugelassene E-Mail-Adressen (leerzeichengetrennt)",
    "Platform administrator login (username or email)": "Login des Plattform-Administrators (Benutzername oder E-Mail)",
    "Platform administrator password": "Passwort des Plattform-Administrators",
    "12+ characters with lowercase, uppercase, digit and symbol.":
        "Mindestens 12 Zeichen mit Klein- und Großbuchstaben, Ziffer und Sonderzeichen.",
    "Use one password for all local infrastructure superusers?":
        "Ein gemeinsames Passwort für alle lokalen Infrastruktur-Superuser verwenden?",
    "Local infrastructure administrator password": "Lokales Infrastruktur-Administratorpasswort",
    # Express, advanced, review, install
    "Express asks only what a default installation needs. Change anything later under Advanced.":
        "Express fragt nur ab, was eine Standardinstallation benötigt. Alles Weitere lässt sich unter Erweitert ändern.",
    "Express configuration complete.": "Express-Konfiguration abgeschlossen.",
    "Next: Test credentials, then Install.": "Nächster Schritt: Zugangsdaten testen, dann Installieren.",
    "Each section walks every input that applies to your answers.":
        "Jeder Bereich geht alle Eingaben durch, die auf Ihre Antworten zutreffen.",
    "No problems found.": "Keine Probleme gefunden.",
    "Fix these first (Review lists them too):": "Beheben Sie zuerst Folgendes (auch unter Prüfen aufgeführt):",
    "Still missing or invalid:": "Noch fehlend oder ungültig:",
    "Install anyway?": "Trotzdem installieren?",
    "Install or update the platform now?": "Plattform jetzt installieren oder aktualisieren?",
    "This changes this host: packages, firewall, K3s and every selected platform service. A first installation takes "
    "30-60 minutes. Reruns keep existing data.":
        "Dies ändert diesen Host: Pakete, Firewall, K3s und alle gewählten Plattformdienste. Eine Erstinstallation dauert "
        "30–60 Minuten. Erneute Durchläufe bewahren vorhandene Daten.",
    "Installation complete and verified.": "Installation abgeschlossen und verifiziert.",
    "Installation finished, but verification found problems:": "Installation beendet, aber die Prüfung fand Probleme:",
    "What the next run will do": "Was der nächste Lauf ausführt",
    "Leave empty to keep the current value.": "Leer lassen, um den aktuellen Wert zu behalten.",
    "Leave empty for the default.": "Leer lassen für den Standardwert.",
    "This host has blocking problems:": "Dieser Host hat blockierende Probleme:",
    "Type the value": "Wert eingeben",
    "Read it from a protected file (keeps it out of the input file)":
        "Aus einer geschützten Datei lesen (bleibt außerhalb der Eingabedatei)",
    "Generate a strong password": "Starkes Passwort generieren",
    "One line, owned by you, mode 600.": "Eine Zeile, in Ihrem Besitz, Modus 600.",
    "Record it in your password manager now. It is saved in the input file and not shown again.":
        "Speichern Sie es jetzt in Ihrem Passwortmanager. Es wird in der Eingabedatei abgelegt und nicht erneut angezeigt.",
    "The values do not match. Try again.": "Die Werte stimmen nicht überein. Erneut versuchen.",
    "a path is required": "ein Pfad ist erforderlich",
    "Add more servers to this cluster during installation?": "Während der Installation weitere Server zum Cluster hinzufügen?",
    "Choose No for one server; you can add servers later from the main menu.":
        "Wählen Sie Nein für einen einzelnen Server; weitere Server lassen sich später im Hauptmenü hinzufügen.",
    "Save your answers before quitting?": "Antworten vor dem Beenden speichern?",
    "The platform is not installed on this host yet.": "Die Plattform ist auf diesem Host noch nicht installiert.",
    "Install the platform first; repositories are imported into its GitLab.":
        "Installieren Sie zuerst die Plattform; Repositories werden in deren GitLab importiert.",
    "Install the platform on this server first; it enrolls the new servers.":
        "Installieren Sie die Plattform zuerst auf diesem Server; er nimmt die neuen Server auf.",
    "Role of this machine": "Rolle dieser Maschine",
    "Enroll new control planes from this server over SSH": "Neue Control Planes von diesem Server per SSH aufnehmen",
    "Enroll new workers from this server over SSH": "Neue Worker-Knoten von diesem Server per SSH aufnehmen",
    "Join THIS machine to an existing cluster": "DIESE Maschine einem bestehenden Cluster beitreten lassen",
    "Host checks": "Serverprüfungen", "Credential checks": "Zugangsdatenprüfungen",
    # Deploy
    "Current deployments": "Aktuelle Bereitstellungen",
    "What to deploy": "Was bereitgestellt werden soll",
    "No environment-aware applications are registered yet.": "Es sind noch keine umgebungsfähigen Anwendungen registriert.",
    "Branch or tag to build and deploy (empty: default branch)":
        "Branch oder Tag zum Bauen und Bereitstellen (leer: Standard-Branch)",
    "Release version to promote (for example 1.2.3)": "Freizugebende Release-Version (zum Beispiel 1.2.3)",
    "Publish a new release from the default branch": "Ein neues Release vom Standard-Branch veröffentlichen",
    "Promote an existing release version": "Eine bestehende Release-Version weiterbefördern",
    "The release gate is waiting for approval in GitLab; the log shows its link.":
        "Das Release-Gate wartet auf Genehmigung in GitLab; das Protokoll enthält den Link.",
    "The cluster API is not reachable from this account yet.": "Die Cluster-API ist von diesem Konto noch nicht erreichbar.",
    "Sign in with the platform administrator login.": "Melden Sie sich mit dem Plattform-Administrator-Login an.",
    "Other environments": "Weitere Umgebungen",
    # Maintenance
    "Maintenance": "Wartung",
    "Run the recovery backup now": "Wiederherstellungssicherung jetzt starten",
    "Unseal Vault now": "Vault jetzt entsiegeln",
    "Apply Kubernetes API audit logging now (restarts K3s)": "Kubernetes-API-Audit-Protokollierung jetzt anwenden (startet K3s neu)",
    "Rotate local infrastructure administrator passwords": "Lokale Infrastruktur-Administratorpasswörter rotieren",
    "Audit cluster hosts with Lynis": "Cluster-Hosts mit Lynis prüfen",
    "Validate rendered profiles against the API server": "Gerenderte Profile gegen den API-Server validieren",
    "Failed host maintenance units": "Fehlgeschlagene Host-Wartungseinheiten",
    "Earlier run logs": "Frühere Ausführungsprotokolle",
    "Create a support bundle (secrets redacted)": "Support-Paket erstellen (Secrets geschwärzt)",
    "Compliance report and evidence pack": "Compliance-Bericht und Nachweispaket",
    "Access review sheet (who has access to what)": "Zugriffsüberprüfung (wer hat worauf Zugriff)",
    "Record this server's monthly cost (cost showback)": "Monatliche Kosten dieses Servers erfassen (Kostenzuordnung)",
    "Export the encrypted recovery kit": "Verschlüsseltes Recovery-Kit exportieren",
    "Verify a recovery kit against the current keys": "Ein Recovery-Kit gegen die aktuellen Schlüssel prüfen",
    "Install the API audit policy and restart K3s if needed?":
        "API-Audit-Richtlinie installieren und K3s bei Bedarf neu starten?",
    "The Kubernetes API is unavailable for about a minute; running workloads keep running. Prefer a maintenance window "
    "on single-server clusters.":
        "Die Kubernetes-API ist etwa eine Minute lang nicht erreichbar; laufende Workloads laufen weiter. Nutzen Sie bei "
        "Einzelserver-Clustern nach Möglichkeit ein Wartungsfenster.",
    "Restart K3s": "K3s neu starten",
    "Separate keys": "Schlüssel trennen", "Keep in archives": "In Archiven behalten",
    "Path of the recovery kit to verify": "Pfad zum zu prüfenden Recovery-Kit",
    "Currency (ISO 4217 code)": "Währung (ISO-4217-Code)",
    "Where the price comes from, for example the offer or invoice (optional)":
        "Quelle des Preises, z. B. Angebot oder Rechnung (optional)",
    "No run logs yet.": "Noch keine Ausführungsprotokolle vorhanden.",
    "Run logs (newest first)": "Ausführungsprotokolle (neueste zuerst)",
    "Support bundle written:": "Support-Paket geschrieben:",
    "The support bundle failed:": "Support-Paket fehlgeschlagen:",
    "Failed swirl-cloud units:": "Fehlgeschlagene swirl-cloud-Einheiten:",
    "Unattended reruns:": "Unbeaufsichtigte Wiederholungsläufe:",
    # Checks
    "Operating system": "Betriebssystem", "Architecture": "Architektur", "CPU": "Prozessor",
    "Memory": "Arbeitsspeicher", "Free disk": "Freier Speicherplatz", "Internet egress": "Ausgehender Internetzugang",
    "Cloudflare token": "Cloudflare-Token", "GitHub token": "GitHub-Token", "Tailscale token": "Tailscale-Token",
    "OVHcloud API keys": "OVHcloud-API-Schlüssel", "S3 backup keys": "S3-Sicherungsschlüssel",
    "downloads are reachable": "Downloads sind erreichbar",
    "80, 443 and 6443 are free": "80, 443 und 6443 sind frei",
    "no Cloudflare, GitHub, Tailscale or SMTP credentials entered yet": "noch keine Cloudflare-, GitHub-, Tailscale- oder SMTP-Zugangsdaten eingegeben",
    "can list tailnet devices": "kann Tailnet-Geräte auflisten",
    "accessible with admin rights": "mit Administratorrechten erreichbar",
}

DE_PATTERNS = [
    (r"Swirl Cloud setup  \|  (.+)", r"Swirl Cloud Einrichtung  |  \1"),
    (r"(\s*)K3s on this host:  installed", r"\1K3s auf diesem Host: installiert"),
    (r"(\s*)K3s on this host:  not installed", r"\1K3s auf diesem Host: nicht installiert"),
    (r"(\s*)Cluster nodes:     (.*)", r"\1Cluster-Knoten:      \2"),
    (r"(\s*)Input file:        (.*) \(saved\)", r"\1Eingabedatei:        \2 (gespeichert)"),
    (r"(\s*)Input file:        (.*) \(not saved yet\)", r"\1Eingabedatei:        \2 (noch nicht gespeichert)"),
    (r"(\s*)Answers:           (.*)", r"\1Antworten:           \2"),
    (r"(\s*)Open problems:     (.*)", r"\1Offene Probleme:     \2"),
    (r"Saved and validated (.+)\.", r"\1 gespeichert und validiert."),
    (r"Saved (.+), but the installer rejected it:", r"\1 gespeichert, aber vom Installer abgelehnt:"),
    (r"The installation stopped \(exit code (\d+)\)\. Last lines:", r"Die Installation wurde gestoppt (Exit-Code \1). Letzte Zeilen:"),
    (r"Full log: (.+)", r"Vollständiges Protokoll: \1"),
    (r"Enrollment stopped \(exit code (\d+)\)\. Last lines:", r"Die Aufnahme wurde gestoppt (Exit-Code \1). Letzte Zeilen:"),
    (r"Repository import stopped \(exit code (\d+)\)\. Last lines:", r"Der Repository-Import wurde gestoppt (Exit-Code \1). Letzte Zeilen:"),
    (r"The deployment did not complete \(exit code (\d+)\)\. Last lines:", r"Die Bereitstellung wurde nicht abgeschlossen (Exit-Code \1). Letzte Zeilen:"),
    (r"(.+) finished with exit code (\d+)\.", r"\1 beendet mit Exit-Code \2."),
    (r"(.+) is not installed on this host\.", r"\1 ist auf diesem Host nicht installiert."),
    (r"Environment for (.+)", r"Umgebung für \1"),
    (r"Deploy (.+) to (.+)", r"\1 nach \2 bereitstellen"),
    (r"Portal: (.+)", r"Portal: \1"),
    (r"(\d+) cores \((\d+)\+ recommended\)", r"\1 Kerne (\2+ empfohlen)"),
    (r"(\d+) GiB \((\d+)\+ GiB recommended for every platform service\)", r"\1 GiB (\2+ GiB für alle Plattformdienste empfohlen)"),
    (r"(\d+) GiB under /var/lib \((\d+)\+ GiB recommended\)", r"\1 GiB unter /var/lib (\2+ GiB empfohlen)"),
    (r"(.+): tested on (.+) only; the installer refuses it unless you choose Install anyway \(--allow-untested-system\)",
     r"\1: nur auf \2 getestet; der Installer lehnt dies ab, sofern Sie nicht Trotzdem installieren wählen (--allow-untested-system)"),
    (r"authenticates as (.+)", r"authentifiziert als \1"),
    (r"not accepted \(HTTP (\d+)\)", r"abgelehnt (HTTP \1)"),
    (r"Rotation stopped \(exit code (\d+)\); rerun resumes with START_AT\. Last lines:",
     r"Rotation gestoppt (Exit-Code \1); ein erneuter Lauf setzt mit START_AT fort. Letzte Zeilen:"),
    (r"Path of the file holding (.+)\.", r"Pfad der Datei mit \1."),
    (r"about (\d+) GiB for data, survives no disk or node loss",
     r"ca. \1 GiB für Daten, übersteht keinen Festplatten- oder Knotenausfall"),
    (r"about (\d+) GiB for data, survives the loss of one node", r"ca. \1 GiB für Daten, übersteht den Ausfall eines Knotens"),
    (r"about (\d+) GiB for data, survives the loss of two nodes", r"ca. \1 GiB für Daten, übersteht den Ausfall von zwei Knoten"),
]
DE_COMPILED = [(re.compile(pattern + r"\Z"), template) for pattern, template in DE_PATTERNS]

CATALOGS = {
    "fr": (FR, COMPILED, "Confirmer : "),
    "de": (DE, DE_COMPILED, "Bestätigen: "),
}


def translate_line(line):
    stripped = line.strip()
    if not stripped or LANGUAGE not in CATALOGS:
        return line
    table, compiled, confirm_prefix = CATALOGS[LANGUAGE]
    indent = line[:len(line) - len(line.lstrip())]
    if stripped in table:
        return indent + table[stripped]
    if stripped.startswith("Confirm: "):
        rest = stripped.removeprefix("Confirm: ")
        return f"{indent}{confirm_prefix}{table.get(rest, rest)}"
    for pattern, template in compiled:
        if pattern.match(line):
            return pattern.sub(template, line)
    return line


def t(text):
    """Translate hub text for the selected language; English is returned unchanged."""
    if LANGUAGE not in CATALOGS or not text:
        return text
    table = CATALOGS[LANGUAGE][0]
    if text in table:
        return table[text]
    return "\n".join(translate_line(line) for line in text.split("\n"))
