# Offline geolocation data

Used by the dashboard attack map (`attack_map.py`, `geo.py`). Nothing is sent outside the platform to look up an address.

- `geoip-v4.txt.gz`: IPv4 address ranges to country, built from the IP to Country Lite database by DB-IP
  (https://db-ip.com), licensed under Creative Commons Attribution 4.0. Each line is `<hex delta from the previous
  range start>,<ISO country code>`; `ZZ` marks unassigned space. Adjacent ranges of the same country are merged.
- `countries.json`: country codes, names and centre points from world-countries (https://github.com/mledoze/countries),
  Open Database License 1.0.

To refresh, rebuild both files from the latest releases with the same format (`geo.py` reads them at first use).
