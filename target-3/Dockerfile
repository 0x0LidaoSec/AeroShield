FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

# Install target services: Tomcat, MySQL, OpenJDK, Python
RUN apt-get update && apt-get install -y \
    tomcat9 \
    python3 \
    python3-pip \
    mysql-server \
    wget \
    net-tools \
    && rm -rf /var/lib/apt/lists/*

# ----------------------------------------------------
# 1. Apache Tomcat Manager RCE (CVE-2017-12617)
# ----------------------------------------------------
# Tomcat configuration with vulnerable Manager App
# Enabling PUT method and creating weak admin user
RUN sed -i 's/readonly="true"/readonly="false"/' /etc/tomcat9/web.xml || echo "Failed to set readonly=false"
RUN echo '<tomcat-users><user username="admin" password="password" roles="manager-gui,manager-script,manager-jmx,manager-status"/></tomcat-users>' > /etc/tomcat9/tomcat-users.xml

# ----------------------------------------------------
# 2. MySQL Auth Bypass (CVE-2012-2122)
# ----------------------------------------------------
# MySQL 5.5/5.1 style memcmp vulnerability simulation
# For demo purposes, we install standard MySQL but configure it 
# with no root password and bind it to all interfaces
RUN usermod -d /var/lib/mysql/ mysql
RUN sed -i 's/bind-address\s*=\s*127.0.0.1/bind-address = 0.0.0.0/' /etc/mysql/mysql.conf.d/mysqld.cnf

# Create an entrypoint script
RUN echo '#!/bin/bash\n\
service tomcat9 start\n\
service mysql start\n\
# Configure MySQL weak auth\n\
sleep 3\n\
mysql -e "ALTER USER '\''root'\''@'\''localhost'\'' IDENTIFIED WITH mysql_native_password BY '\'''\'';"\n\
mysql -e "CREATE USER IF NOT EXISTS '\''root'\''@'\''%'\'' IDENTIFIED WITH mysql_native_password BY '\'''\'';"\n\
mysql -e "GRANT ALL PRIVILEGES ON *.* TO '\''root'\''@'\''%'\'' WITH GRANT OPTION;"\n\
mysql -e "FLUSH PRIVILEGES;"\n\
tail -f /dev/null' > /entrypoint.sh \
    && chmod +x /entrypoint.sh

EXPOSE 8080 3306

ENTRYPOINT ["/entrypoint.sh"]
