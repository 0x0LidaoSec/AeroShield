# AeroShield 🛡️

**Plateforme d'audit et de remédiation cybersécurité assistée par IA pour équipements de sûreté aéroportuaire connectés (IoT/OT).**

> Projet POC — Équipe UNDERTAKER — CNISAI/AVSEC 2026 (ANAC-Togo)

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                   aeroshield-net (172.28.0.0/24)        │
│                                                         │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌────────┐ │
│  │ target-1 │  │   zeek   │  │ backend  │  │frontend│ │
│  │ .0.10    │  │ .0.20    │  │ .0.30    │  │ .0.40  │ │
│  │ Telnet   │  │ Passive  │  │ FastAPI  │  │ React  │ │
│  │ HTTP     │  │ Capture  │  │ Scan/CVE │  │ Vite   │ │
│  │ SNMP     │  │          │  │ AI/LLM   │  │        │ │
│  └──────────┘  └──────────┘  └──────────┘  └────────┘ │
└─────────────────────────────────────────────────────────┘
```

## Quick Start

```bash
# 1. Clone and configure
cp .env.example .env
# Edit .env with your API keys (optional for Step 1)

# 2. Build and start (without Zeek for now)
docker compose up --build -d

# 3. Verify
docker compose ps
curl http://localhost:8000/health

# 4. Open dashboard
open http://localhost:5173
```

## Services

| Service    | Port       | Description                           |
|------------|------------|---------------------------------------|
| `frontend` | 5173       | React dashboard (Vite dev server)     |
| `backend`  | 8000       | FastAPI REST API                      |
| `target-1` | 23, 80, 161| Simulated vulnerable IoT device       |
| `zeek`     | —          | Passive network analyzer (Step 4)     |

## Development

All services mount source code as volumes for hot-reload:
- Backend: `./backend` → `/app` (Uvicorn `--reload`)
- Frontend: `./frontend` → `/app` (Vite HMR)

### Start Zeek (when ready)

```bash
docker compose --profile full up -d
```

## Roadmap

- [x] Step 1: Docker Compose + basic containers + connectivity
- [ ] Step 2: Network scanner (Nmap)
- [ ] Step 3: CVE cross-referencing (NVD API)
- [ ] Step 4: Zeek network analysis
- [ ] Step 5: AI interpretation (OpenRouter)
- [ ] Step 6: Full API (scan pipeline, reports)
- [ ] Step 7: Complete React dashboard

## License

Internal project — CNISAI/AVSEC 2026
