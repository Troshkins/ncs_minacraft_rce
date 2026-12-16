#!/bin/sh
# Start the pinned vanilla server as an unprivileged user from /data.
set -eu

cd /data

if [ "${EULA:-FALSE}" != "TRUE" ]; then
    echo "EULA is not accepted. Set EULA=TRUE in .env only if you agree to https://aka.ms/MinecraftEULA" >&2
    exit 1
fi

if ! grep -Eq '^resource-pack=.+' /config/server.properties 2>/dev/null; then
    echo "minecraft/server.properties has no resource pack URL." >&2
    echo "Run 'make config' on the Docker host, then start the lab again." >&2
    exit 1
fi

# The rendered properties file is mounted read-only; the server reads its own copy.
cp /config/server.properties /data/server.properties
[ -f eula.txt ] || echo "eula=true" > eula.txt

JAVA_ARGS="-Xms512M -Xmx${MEMORY:-2G}"

if [ "$(id -u)" = "0" ]; then
    chown -R minecraft:minecraft /data
    exec runuser -u minecraft -- java $JAVA_ARGS -jar /opt/minecraft/server.jar nogui
fi

exec java $JAVA_ARGS -jar /opt/minecraft/server.jar nogui
