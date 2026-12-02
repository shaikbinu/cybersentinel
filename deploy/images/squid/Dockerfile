ARG BASE
FROM ${BASE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends squid \
 && apt-get clean && rm -rf /var/lib/apt/lists/* \
 && install -d -o proxy -g proxy /run/squid
USER proxy
EXPOSE 3128
ENTRYPOINT ["squid", "-N", "-f", "/etc/squid/squid.conf"]
