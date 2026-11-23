# The AUDIT ROOM enclave image (auditroom/README.md): the supervisor (Go, standard library), Node, the server (one bundle) and the
# vendor this image holds (vendor.json — so the PCR0 fixes the keys and anchors it trusts), and git + gzip at the exact versions that
# reproduce the vendor's release archives (lib/history.mjs: git 2.47.3 + gzip 1.13, measured 2026-11-23). The base and the apt snapshot
# are pinned (by digest and by date); every version is named.
FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2
RUN printf 'Types: deb\nURIs: http://snapshot.debian.org/archive/debian/20261118T000000Z\nSuites: trixie trixie-updates\nComponents: main\n\nTypes: deb\nURIs: http://snapshot.debian.org/archive/debian-security/20261118T000000Z\nSuites: trixie-security\nComponents: main\n' > /etc/apt/sources.list.d/debian.sources \
  && printf 'Acquire::Check-Valid-Until "false";\nAcquire::Retries "5";\n' > /etc/apt/apt.conf.d/99snapshot
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates=20250419+deb13u1 git=1:2.47.3-0+deb13u1 git-man=1:2.47.3-0+deb13u1 gzip=1.13-1+deb13u1 \
  && rm -rf /var/lib/apt/lists/* /var/log/apt /var/log/dpkg.log /var/log/alternatives.log /var/cache/ldconfig/aux-cache /var/cache/debconf/*-old /var/lib/dpkg/*-old
COPY arsupervisor /usr/local/bin/arsupervisor
COPY node /usr/local/bin/node
COPY app /opt/auditroom
CMD ["/usr/local/bin/arsupervisor"]
