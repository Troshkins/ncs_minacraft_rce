# Vanilla Minecraft server pinned to the release the vulnerable client speaks (26.3).
# The jar comes from Mojang and is checked against the SHA-1 of their version manifest.
FROM eclipse-temurin:25-jre-noble

ARG MC_VERSION=26.3
ARG SERVER_SHA1=33680f5f2ac32864d6d7cf5e56a705fdb3e05f4c

RUN apt-get update \
 && apt-get install -y --no-install-recommends curl ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /opt/minecraft \
 && curl -fsSL -o /opt/minecraft/server.jar \
      "https://piston-data.mojang.com/v1/objects/${SERVER_SHA1}/server.jar" \
 && echo "${SERVER_SHA1}  /opt/minecraft/server.jar" | sha1sum -c - \
 && useradd --system --uid 10000 --home-dir /data minecraft \
 && chmod 755 /opt/minecraft/server.jar

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 755 /usr/local/bin/entrypoint.sh

WORKDIR /data
VOLUME /data
EXPOSE 25565 25575
ENTRYPOINT ["entrypoint.sh"]
