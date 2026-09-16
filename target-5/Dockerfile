FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

# Install target services: SSH, Java (for ES), Apache/PHP (for DVWA)
RUN apt-get update && apt-get install -y \
    openssh-server \
    openjdk-11-jre \
    apache2 \
    php \
    php-mysqli \
    php-gd \
    mariadb-server \
    wget \
    git \
    && rm -rf /var/lib/apt/lists/*

# ----------------------------------------------------
# 1. SSH User Enumeration (CVE-2016-6210) & Weak Passwords
# ----------------------------------------------------
RUN mkdir -p /var/run/sshd
RUN useradd -m -s /bin/bash user1 && echo "user1:password" | chpasswd
RUN useradd -m -s /bin/bash admin && echo "admin:admin" | chpasswd
RUN echo "backup:backup" | chpasswd
# Configure SSH to allow password auth
RUN sed -i 's/#PasswordAuthentication yes/PasswordAuthentication yes/' /etc/ssh/sshd_config
# In a real environment, we'd compile an old OpenSSH, but for simulation, the weak passwords suffice

# ----------------------------------------------------
# 2. Elasticsearch RCE (CVE-2015-1427)
# ----------------------------------------------------
# Install vulnerable ES 1.4.4
RUN wget https://download.elastic.co/elasticsearch/elasticsearch/elasticsearch-1.4.4.deb -P /tmp/ \
    && dpkg -i /tmp/elasticsearch-1.4.4.deb || true \
    && rm /tmp/elasticsearch-1.4.4.deb
RUN sed -i 's/#script.disable_dynamic: true/script.disable_dynamic: false/' /etc/elasticsearch/elasticsearch.yml \
    || echo "script.disable_dynamic: false" >> /etc/elasticsearch/elasticsearch.yml

# ----------------------------------------------------
# 3. DVWA (OWASP Top 10)
# ----------------------------------------------------
RUN rm -rf /var/www/html/* \
    && git clone https://github.com/digininja/DVWA.git /var/www/html/ \
    && chown -R www-data:www-data /var/www/html/ \
    && cp /var/www/html/config/config.inc.php.dist /var/www/html/config/config.inc.php \
    && sed -i "s/db_password' \]/db_password' ] = ''/g" /var/www/html/config/config.inc.php

# Create an entrypoint script
RUN echo '#!/bin/bash\n\
service ssh start\n\
service elasticsearch start\n\
service mariadb start\n\
# Setup DB for DVWA\n\
sleep 3\n\
mysql -e "CREATE DATABASE dvwa;"\n\
mysql -e "CREATE USER '\''dvwa'\''@'\''localhost'\'' IDENTIFIED BY '\'''\'';"\n\
mysql -e "GRANT ALL PRIVILEGES ON dvwa.* TO '\''dvwa'\''@'\''localhost'\'';"\n\
mysql -e "FLUSH PRIVILEGES;"\n\
service apache2 start\n\
tail -f /dev/null' > /entrypoint.sh \
    && chmod +x /entrypoint.sh

EXPOSE 22 9200 9300 80

ENTRYPOINT ["/entrypoint.sh"]
