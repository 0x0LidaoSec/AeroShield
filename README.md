<p align="center">
  <strong>🛡️ AeroShield 🦀</strong><br/>
  <em>Airport IoT/OT Cybersecurity Audit Platform — 100% Rust</em>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Rust-1.80+-orange?logo=rust" />
  <img src="https://img.shields.io/badge/Backend-Axum-blue" />
  <img src="https://img.shields.io/badge/Frontend-Yew%20WASM-green" />
  <img src="https://img.shields.io/badge/DB-FoundationDB-purple" />
  <img src="https://img.shields.io/badge/IDS-Zeek-red" />
  <img src="https://img.shields.io/badge/AI-DeepSeek-yellow" />
</p>

---

# AeroShield

**AeroShield** est une plateforme d'audit de cybersécurité automatisée destinée aux équipements industriels et IoT des infrastructures aéroportuaires (CCTV, SCADA, automates BHS, portiques de sécurité, systèmes de gestion de piste).

Le projet est développé entièrement en **Rust** dans le cadre du programme **UNDERTAKER — CNISAI/AVSEC 2026** (ANAC-Togo).

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    AeroShield Platform                       │
├─────────────┬──────────────┬────────────────┬───────────────┤
│  Frontend   │   Backend    │  FoundationDB  │     Zeek      │
│  (Yew/WASM) │  (Axum/Rust) │   (KV Store)   │  (IDS/Host)   │
│  Port 5173  │  Port 8000   │   Port 4500    │  Bridge Sniff │
├─────────────┴──────────────┴────────────────┴───────────────┤
│              Docker Network: 172.28.0.0/24                   │
├──────┬──────┬──────┬──────┬──────┬──────┬──────┬──────┬─────┤
│ T-1  │ T-2  │ T-3  │ T-4  │ T-5  │ T-6  │ T-7  │ T-8  │ ...│
│ .10  │ .11  │ .12  │ .13  │ .14  │ .15  │ .16  │ .17  │    │
└──────┴──────┴──────┴──────┴──────┴──────┴──────┴──────┴─────┘
         10 Vulnerable Targets (Metasploitable, Vulhub, DVWA)
```

---

## 🎯 Cibles Vulnérables (Targets)

Le réseau de test contient **10 cibles** exposant de **vraies vulnérabilités** avec des CVE connues :

| # | Nom | Image Docker | CVEs Principales | CVSS | Ports |
|---|-----|-------------|-----------------|------|-------|
| 1 | Security Gate Controller | Custom Alpine | CVE-2002-0012/0013 (SNMPv1) | 5.0 | 23, 80, 161/udp |
| 2 | **Metasploitable2** | `tleemcjr/metasploitable2` | **CVE-2011-2523** (vsftpd backdoor), CVE-2012-1823 (PHP-CGI), CVE-2014-3566 (POODLE) | **10.0** | 21, 22, 23, 80, 139, 445, 3306 |
| 3 | Vulnerable SSH | `vulnerables/cve-2016-6515` | **CVE-2016-6210** (user enum), CVE-2016-0777 | 5.3 | 22 |
| 4 | Apache Struts2 RCE | `piesecurity/apache-struts2-cve-2017-5638` | **CVE-2017-5638** (Equifax breach RCE) | **10.0** | 8080 |
| 5 | SambaCry | `vulnerables/cve-2017-7494` | **CVE-2017-7494** (Remote Code Execution) | **9.8** | 139, 445 |
| 6 | MySQL Auth Bypass | `vulnerables/cve-2012-2122` | **CVE-2012-2122** (memcmp timing attack) | 5.1 | 3306 |
| 7 | Apache Tomcat PUT RCE | `vulhub/tomcat:8.0` | **CVE-2017-12617** (JSP Upload RCE) | **8.1** | 8080 |
| 8 | Elasticsearch RCE | `vulhub/elasticsearch:1.4.4` | **CVE-2015-1427** (Groovy sandbox bypass) | **7.5** | 9200, 9300 |
| 9 | Redis Sandbox Escape | `vulhub/redis:5.0.7` | **CVE-2022-0543** (Lua sandbox → RCE) | **10.0** | 6379 |
| 10 | DVWA | `vulnerables/web-dvwa` | OWASP Top 10 (SQLi, XSS, CSRF, Command Injection) | N/A | 80 |

---

## ⚙️ Stack Technique

| Composant | Technologie | Rôle |
|-----------|------------|------|
| **Backend** | Rust / Axum / Tokio | Serveur API REST asynchrone, orchestration des scans Nmap, appels NVD & DeepSeek IA |
| **Frontend** | Rust / Yew / WebAssembly | Interface graphique compilée en `.wasm`, servie par Nginx |
| **Base de données** | FoundationDB 7.1 | Store distribué Clé-Valeur pour la persistance des rapports et de l'état |
| **Scanner** | Nmap (via `tokio::process`) | Exécution et parsing XML des résultats de scan réseau |
| **IA** | DeepSeek API | Analyse des résultats de scan, recommandations de remédiation (FR/EN) |
| **CVE Enrichment** | NVD REST API 2.0 | Enrichissement des services détectés avec les vulnérabilités connues |
| **IDS** | Zeek (mode Host) | Capture et analyse passive du trafic réseau Docker en temps réel |

---

## 🚀 Démarrage Rapide

### Prérequis

- Docker & Docker Compose v2
- Clé API DeepSeek (optionnel, pour l'analyse IA)
- Clé API NVD (optionnel, pour l'enrichissement CVE)

### Installation

```bash
# 1. Cloner le repository
git clone https://github.com/0x0LidaoSec/AeroShield.git
cd AeroShield

# 2. Configurer les clés API
cp .env.example .env
# Editer .env avec vos clés API

# 3. Lancer toute la plateforme
docker-compose up -d --build

# 4. Accéder à l'interface
# Frontend:  http://localhost:5173
# API:       http://localhost:8000/health
```

### Arrêt

```bash
docker-compose down -v
```

---

## 📁 Structure du Projet

```
AeroShield/
├── backend/                 # Backend Rust (Axum)
│   ├── Cargo.toml           # Dépendances Rust
│   ├── Dockerfile           # Build multi-stage (rust → debian-slim)
│   ├── src/
│   │   ├── main.rs          # Serveur Axum, routes API
│   │   ├── lib.rs           # Exports publics des modules
│   │   ├── models.rs        # Structures de données (Serde)
│   │   ├── scanner.rs       # Exécution Nmap + parsing XML
│   │   ├── ai.rs            # Client DeepSeek (analyse IA)
│   │   ├── nvd.rs           # Client NVD (enrichissement CVE)
│   │   └── zeek_parser.rs   # Parsing des logs Zeek JSON
│   └── tests/
│       ├── integration_test.rs  # Tests d'intégration
│       └── system_test.rs       # Tests système E2E
│
├── frontend/                # Frontend Rust (Yew/WASM)
│   ├── Cargo.toml           # Dépendances Yew
│   ├── Dockerfile           # Build trunk → Nginx
│   ├── index.html           # Point d'entrée HTML
│   └── src/
│       └── main.rs          # Composants Yew
│
├── target/                  # Target-1 (Custom Alpine vulnérable)
│   ├── Dockerfile
│   └── entrypoint.sh
│
├── zeek/                    # Configuration Zeek IDS
│   ├── Dockerfile
│   ├── entrypoint.sh
│   └── local.zeek
│
├── docker-compose.yml       # Orchestration complète
├── .env                     # Variables d'environnement
├── .env.example             # Template des variables
└── README.md                # Ce fichier
```

---

## 🧪 Tests

### Tests Unitaires
```bash
cargo test --lib
```
Testent le parsing XML Nmap, la désérialisation JSON Zeek, et le formatage des prompts IA.

### Tests d'Intégration
```bash
cargo test --test integration_test
```
Testent les appels réseau réels (API NVD) et la robustesse du parser Zeek.

### Tests Système (E2E)
```bash
# Nécessite que docker-compose soit en cours d'exécution
cargo test --test system_test -- --ignored
```
Testent le pipeline complet : API REST → Nmap → FoundationDB → Frontend.

---

## 📊 API Endpoints

| Méthode | Route | Description |
|---------|-------|-------------|
| `GET` | `/health` | Health check du backend |
| `GET` | `/api/targets` | Liste des cibles vulnérables |
| `GET` | `/api/stats` | Statistiques du dashboard |
| `POST` | `/api/scan` | Lancer un scan asynchrone |
| `POST` | `/api/scan/sync` | Lancer un scan synchrone |
| `GET` | `/api/scan/:id` | Statut d'un scan en cours |
| `DELETE` | `/api/scan/:id` | Annuler un scan |
| `GET` | `/api/reports` | Liste de tous les rapports |
| `GET` | `/api/reports/:id` | Détail d'un rapport |
| `DELETE` | `/api/reports` | Supprimer tous les rapports |
| `GET` | `/api/network-status` | Analyse réseau Zeek |

---

## ⚠️ Avertissement

> **Ce projet est destiné exclusivement à des fins de démonstration, de recherche et d'audit de sécurité autorisé.**
> Les conteneurs cibles contiennent de **vraies vulnérabilités exploitables**. Ne jamais exposer ce réseau sur Internet ou sur un réseau de production.

---

## 📜 Licence

MIT License — Voir [LICENSE](LICENSE)

---

<p align="center">
  <strong>UNDERTAKER — CNISAI/AVSEC 2026</strong><br/>
  <em>Agence Nationale de l'Aviation Civile du Togo (ANAC-Togo)</em><br/>
  <code>0x0LidaoSec</code>
</p>
