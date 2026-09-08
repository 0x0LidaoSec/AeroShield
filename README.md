# AeroShield (Rust Edition) 🛡️🦀

**AeroShield** est une plateforme d'audit de cybersécurité automatisée conçue pour les équipements industriels et IoT des aéroports (CCTV, SCADA, automates BHS, portiques).

Cette nouvelle version est développée entièrement en **Rust**, offrant des performances exceptionnelles, une sécurité mémoire stricte et une architecture scalable avec **FoundationDB**.

## Architecture Technique

- **Backend (Rust / Axum)** : Orchestrateur ultra-rapide gérant les scans Nmap, l'intégration avec DeepSeek IA, et les requêtes NVD (CVE).
- **Frontend (Rust / Yew / WebAssembly)** : Interface utilisateur dynamique et réactive compilée en WASM.
- **Base de Données (FoundationDB)** : Stockage distribué Clé-Valeur pour la persistance des rapports et cibles.
- **Analyse Réseau (Zeek)** : IDS en mode Host pour capturer et analyser le trafic réseau Docker en temps réel.
- **Cibles (Docker & Metasploitable)** : Réseau de conteneurs vulnérables simulant des équipements aéroportuaires et exposant de véritables failles (Metasploitable2) pour valider les audits.

## Lancement

```bash
docker-compose up -d --build
```

L'interface WebAssembly sera accessible sur le port **5173**.
