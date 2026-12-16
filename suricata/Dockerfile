# Suricata from the Alpine 3.22 repository (7.0.x) with the lab configuration and rules.
FROM alpine:3.22

RUN apk add --no-cache suricata \
 && mkdir -p /etc/suricata/rules /var/log/suricata /captures

COPY suricata.yaml /etc/suricata/suricata.yaml
COPY rules/ncs-minecraft.rules /etc/suricata/rules/ncs-minecraft.rules
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 755 /usr/local/bin/entrypoint.sh

WORKDIR /var/log/suricata
ENTRYPOINT ["entrypoint.sh"]
