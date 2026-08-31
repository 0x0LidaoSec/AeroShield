# ==============================================================
# AeroShield — Zeek Local Configuration (verified script paths)
# All @load paths verified against zeek/zeek:latest image.
# ==============================================================

# ── Core frameworks ───────────────────────────────────────────
@load base/frameworks/logging
@load base/frameworks/notice
@load base/frameworks/files

# ── Protocol analyzers (all in base/) ────────────────────────
@load base/protocols/conn
@load base/protocols/http
@load base/protocols/dns
@load base/protocols/ssh
@load base/protocols/ftp
@load base/protocols/snmp

# ── Policy detection scripts (verified paths) ────────────────
@load policy/misc/detect-traceroute
@load policy/protocols/ssh/detect-bruteforcing
@load policy/protocols/ftp/detect-bruteforcing

# ── Output: JSON for easy parsing ─────────────────────────────
redef LogAscii::use_json = T;

# ── SSH bruteforce: alert after 3 failed attempts ─────────────
redef SSH::password_guesses_limit = 3;

# ── Custom AeroShield notices for OT/IoT protocols ────────────
module AeroShield;

export {
    redef enum Notice::Type += {
        Telnet_Detected,
        Modbus_Detected,
        MQTT_Detected,
        BACnet_Detected,
        FTP_Anon_Detected,
        Port_Scan_Detected,
    };
}

# Track port scan: fire notice when a single source hits many ports
global port_scan_tracker: table[addr] of set[port] &create_expire=2min;

event new_connection(c: connection)
{
    local src = c$id$orig_h;
    local dst = c$id$resp_h;
    local dport = c$id$resp_p;

    # ── Port Scan Detection ──────────────────────────────────
    if (src !in port_scan_tracker)
        port_scan_tracker[src] = set();
    add port_scan_tracker[src][dport];

    if (|port_scan_tracker[src]| == 5)
    {
        NOTICE([$note=AeroShield::Port_Scan_Detected,
                $conn=c,
                $msg=fmt("CRITIQUE: Port scan détecté depuis %s — %d ports sondés", src, |port_scan_tracker[src]|),
                $sub="Comportement de reconnaissance réseau (Nmap/masscan)",
                $identifier=cat(src),
                $suppress_for=2min]);
    }

    # ── Telnet (port 23) — Unencrypted remote access ─────────
    if (dport == 23/tcp)
    {
        NOTICE([$note=AeroShield::Telnet_Detected,
                $conn=c,
                $msg=fmt("CRITIQUE: Connexion Telnet non chiffrée vers %s — credentials exposés en clair", dst),
                $sub="Telnet transmet login/password sans chiffrement",
                $identifier=cat(src, dst),
                $suppress_for=1min]);
    }

    # ── Modbus/TCP (port 502) — SCADA sans auth ───────────────
    if (dport == 502/tcp)
    {
        NOTICE([$note=AeroShield::Modbus_Detected,
                $conn=c,
                $msg=fmt("CRITIQUE: Protocole SCADA Modbus/TCP détecté vers %s — aucune authentification", dst),
                $sub="Permet lecture/écriture de registres industriels sans credentials",
                $identifier=cat(src, dst),
                $suppress_for=2min]);
    }

    # ── MQTT (port 1883) — IoT sans auth ─────────────────────
    if (dport == 1883/tcp)
    {
        NOTICE([$note=AeroShield::MQTT_Detected,
                $conn=c,
                $msg=fmt("ÉLEVÉ: Broker MQTT non sécurisé vers %s — anonymous allowed, no TLS", dst),
                $sub="Un attaquant peut publier/souscrire tous les topics IoT",
                $identifier=cat(src, dst),
                $suppress_for=2min]);
    }

    # ── BACnet/IP (port 47808 UDP) — HVAC sans auth ───────────
    if (dport == 47808/udp)
    {
        NOTICE([$note=AeroShield::BACnet_Detected,
                $conn=c,
                $msg=fmt("ÉLEVÉ: BACnet/IP (automatisme bâtiment) vers %s — aucune authentification", dst),
                $sub="Permet contrôle climatisation/chauffage/accès sans credentials",
                $identifier=cat(src, dst),
                $suppress_for=2min]);
    }
}

# ── FTP Anonymous Login Detection ────────────────────────────
event ftp_request(c: connection, command: string, arg: string)
{
    if (command == "USER" && (arg == "anonymous" || arg == "ftp" || arg == ""))
    {
        NOTICE([$note=AeroShield::FTP_Anon_Detected,
                $conn=c,
                $msg=fmt("CRITIQUE: Login FTP anonyme vers %s — upload de firmware malveillant possible", c$id$resp_h),
                $sub="FTP anonyme avec accès en écriture permet injection de code",
                $identifier=cat(c$id$orig_h, c$id$resp_h),
                $suppress_for=2min]);
    }
}

# ── Init ─────────────────────────────────────────────────────
event zeek_init()
{
    # Only disable streams for modules we actually load
    Log::disable_stream(PacketFilter::LOG);
}
