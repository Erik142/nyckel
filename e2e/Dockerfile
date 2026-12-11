# E2E sshd container (T-06). Three OpenSSH servers for SC-78..SC-85 (REQS E2E environment).
# Test fixtures only: the passwords below are fixed by the spec and are not secrets.
FROM debian:bookworm-slim

# pam_loginuid needs the audit capability, which containers lack: make it optional.
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      bash perl-base openssh-server openssh-client libpam-modules \
 && rm -rf /var/lib/apt/lists/* \
 && sed -i 's/^session[[:space:]]\+required[[:space:]]\+pam_loginuid.so/session optional pam_loginuid.so/' /etc/pam.d/sshd \
 && mkdir -p /run/sshd /var/log/e2e

# Users and fixed passwords (spec fixture). chpasswd has a 1024-byte line limit, so the 1023-byte
# password of longuser is hashed with perl's crypt() (glibc SHA-512, no length cap; `openssl passwd`
# truncates at 256 bytes) and set with usermod -p instead. probe.sh re-verifies the stored hash.
RUN useradd -m -s /bin/bash admin \
 && useradd -m -s /bin/bash jumpuser \
 && useradd -m -s /bin/bash longuser \
 && printf 'admin:canary-7f3a9c\njumpuser:jump-pw-1\n' | chpasswd \
 && usermod -p "$(perl -e 'print crypt("a" x 1023, q{$6$e2esalt$})')" longuser

COPY sshd/ /etc/sshd-e2e/
COPY entrypoint.sh /usr/local/bin/e2e-entrypoint
RUN chmod 0755 /usr/local/bin/e2e-entrypoint

EXPOSE 2201 2202 2203
ENTRYPOINT ["/usr/local/bin/e2e-entrypoint"]
