FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

# Install target services: Samba, Apache, Java
RUN apt-get update && apt-get install -y \
    samba \
    apache2 \
    openjdk-11-jre \
    wget \
    curl \
    netcat-openbsd \
    && rm -rf /var/lib/apt/lists/*

# ----------------------------------------------------
# 1. SambaCry RCE (CVE-2017-7494)
# ----------------------------------------------------
# Vulnerable Samba configuration (writable share, loadable modules)
RUN mkdir -p /srv/samba/share \
    && chmod 0777 /srv/samba/share \
    && groupadd sambashare || true \
    && useradd -m -s /bin/bash -G sambashare sambauser \
    && (echo "samba123"; echo "samba123") | smbpasswd -s -a sambauser \
    && echo "[global]\n\
   workgroup = WORKGROUP\n\
   server string = Samba Server\n\
   server role = standalone server\n\
   log file = /var/log/samba/log.%m\n\
   max log size = 50\n\
   dns proxy = no\n\
   # Vulnerable setting allowing module loading\n\
   nt pipe support = yes\n\
\n\
[public]\n\
   path = /srv/samba/share\n\
   browsable = yes\n\
   read only = no\n\
   guest ok = yes\n\
   create mask = 0777\n\
   directory mask = 0777" > /etc/samba/smb.conf

# ----------------------------------------------------
# 2. Apache Struts2 RCE (CVE-2017-5638)
# ----------------------------------------------------
# Simulate Struts2 environment running on Apache/Tomcat (Port 8080)
# To avoid port conflicts, we'll install tomcat9 here too
RUN apt-get update && apt-get install -y tomcat9 && rm -rf /var/lib/apt/lists/*
# Download a vulnerable Struts2 showcase app
RUN wget https://archive.apache.org/dist/struts/2.3.31/struts-2.3.31-apps.zip -P /tmp/ \
    && apt-get update && apt-get install -y unzip \
    && unzip /tmp/struts-2.3.31-apps.zip -d /tmp/ \
    && cp /tmp/struts-2.3.31/apps/struts2-showcase.war /var/lib/tomcat9/webapps/ROOT.war \
    && rm -rf /tmp/struts*

# Create an entrypoint script
RUN echo '#!/bin/bash\n\
service smbd start\n\
service nmbd start\n\
service tomcat9 start\n\
tail -f /dev/null' > /entrypoint.sh \
    && chmod +x /entrypoint.sh

EXPOSE 139 445 8080

ENTRYPOINT ["/entrypoint.sh"]
