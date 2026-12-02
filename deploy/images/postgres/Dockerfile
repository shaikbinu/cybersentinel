ARG BASE
FROM ${BASE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends pgbackrest \
 && apt-get clean && rm -rf /var/lib/apt/lists/* \
 && install -d -o postgres -g postgres -m 0750 /var/log/pgbackrest /var/spool/pgbackrest /etc/postgresql-tls
COPY pgbackrest.conf /etc/pgbackrest/pgbackrest.conf
COPY cs-entrypoint.sh /usr/local/bin/cs-entrypoint.sh
COPY initdb/ /docker-entrypoint-initdb.d/
RUN chmod 0755 /usr/local/bin/cs-entrypoint.sh && chmod 0644 /etc/pgbackrest/pgbackrest.conf
ENTRYPOINT ["cs-entrypoint.sh"]
CMD ["postgres"]
