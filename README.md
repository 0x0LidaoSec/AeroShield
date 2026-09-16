<p align="center">
  <strong>🛡️ AeroShield 🦀</strong><br/>
  <em>Airport IoT/OT Cybersecurity Audit Platform — 100% Rust</em>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Rust-1.80+-orange?logo=rust" />
  <img src="https://img.shields.io/badge/Backend-Axum-blue" />
  <img src="https://img.shields.io/badge/Frontend-Vanilla_JS-yellow" />
  <img src="https://img.shields.io/badge/Scanner-Nmap-red" />
</p>

---

# AeroShield

**AeroShield** est une plateforme d'audit de cybersécurité automatisée destinée aux équipements industriels et IoT des infrastructures aéroportuaires (CCTV, SCADA, automates BHS, portiques de sécurité, systèmes de gestion de piste).

Le projet est développé en **Rust** (Backend) et **HTML/CSS/JS** (Frontend natif) dans le cadre du programme **UNDERTAKER — CNISAI/AVSEC 2026** (ANAC-Togo).

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    AeroShield Platform                       │
├─────────────────────────────┬───────────────────────────────┤
│          Frontend           │            Backend            │
│       (HTML/CSS/JS SPA)     │          (Rust/Axum)          │
│                             │           Port 8000           │
├─────────────────────────────┴───────────────────────────────┤
│                  Native Host (Ubuntu WSL)                   │
└─────────────────────────────────────────────────────────────┘
                               ▲
                               │ Nmap Scans via Docker container
                               ▼
┌─────────────────────────────────────────────────────────────┐
│              Docker Network: 172.28.0.0/24                  │
├────────┬─────────┬─────────┬─────────┬─────────┬────────────┤
│  T-1   │   T-2   │   T-3   │   T-4   │   T-5   │            │
│  .10   │   .11   │   .12   │   .13   │   .14   │            │
└────────┴─────────┴─────────┴─────────┴─────────┴────────────┘
         5 Vulnerable Targets (Metasploitable, Web, etc.)
```

Le Frontend et le Backend tournent de manière **native** sur le système hôte (WSL) pour des performances optimales, tandis que seules les cibles vulnérables sont conteneurisées via Docker. Le backend exécute les scans Nmap en créant des conteneurs éphémères connectés au réseau cible.

---

## 🎯 Cibles Vulnérables (Targets)

Le réseau de test contient **5 cibles** exposant de **vraies vulnérabilités** avec des CVE connues :

| # | Nom | Image Docker | CVEs Principales | Ports |
|---|-----|-------------|-----------------|-------|
| 1 | Security Gate Controller | Custom Alpine | SNMPv1, Telnet | 23, 80, 161/udp, 6379 |
| 2 | **Metasploitable2** | `tleemcjr/metasploitable2` | **CVE-2011-2523**, CVE-2012-1823 | 21, 22, 23, 80, 139, 445, 3306 |
| 3 | Tomcat / MySQL | Custom Ubuntu | Authentications faibles | 8080, 3306 |
| 4 | Struts2 / Samba | Custom Ubuntu | **CVE-2017-5638**, **CVE-2017-7494** | 139, 445, 8080 |
| 5 | Elasticsearch / SSH | Custom Ubuntu | **CVE-2015-1427** | 22, 9200, 9300 |

---

## ⚙️ Stack Technique

| Composant | Technologie | Rôle |
|-----------|------------|------|
| **Backend** | Rust / Axum / Tokio | Serveur API REST asynchrone, orchestration des scans Nmap |
| **Frontend** | Vanilla JS / CSS | Interface graphique SPA Premium (Dashboard, Rapports) |
| **Scanner** | Nmap (Dockerisé) | Exécution asynchrone et parsing XML des résultats de scan réseau |
| **Mémoire** | Tokio RwLock HashMap | Maintien en mémoire de l'état des scans (sans dépendance externe) |

---

## 🚀 Démarrage Rapide

### Prérequis

- Docker & Docker Compose v2
- Rust (Cargo) installé sur le système hôte (WSL)

### 1. Démarrer le réseau de cibles (Docker)

```bash
cd AeroShield
docker-compose up -d --build
```

### 2. Démarrer l'application AeroShield (Natif)

```bash
cd AeroShield/backend
cargo run --release
```

### 3. Accéder à l'interface

Ouvrez votre navigateur sur : **[http://localhost:8000](http://localhost:8000)**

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
