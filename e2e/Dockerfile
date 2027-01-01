# E2E sshd container (T-06). Four OpenSSH servers for SC-78..SC-85 (REQS E2E environment) and
# SC-357..SC-362 (reqs/pick-unmatched.md).
# Test fixtures only: the passwords below are fixed by the spec and are not secrets.
FROM debian:bookworm-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev libpam0g-dev
COPY long_crypt.c pam_code.c /
RUN gcc -Wall -Wextra -Werror -O2 -shared -fPIC -o /long_crypt.so /long_crypt.c -ldl \
 && gcc -Wall -Wextra -Werror -O2 -shared -fPIC -o /pam_code.so /pam_code.c -lpam

FROM debian:bookworm-slim

# pam_loginuid needs the audit capability, which containers lack: make it optional.
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      bash perl-base openssh-server openssh-client libpam-modules \
 && rm -rf /var/lib/apt/lists/* \
 && sed -i 's/^session[[:space:]]\+required[[:space:]]\+pam_loginuid.so/session optional pam_loginuid.so/' /etc/pam.d/sshd \
 && mkdir -p /run/sshd /var/log/e2e

# libcrypt refuses the 1023-byte password of longuser; see long_crypt.c. The preload file makes sshd
# use the library too.
COPY --from=build /long_crypt.so /usr/local/lib/long_crypt.so
RUN echo /usr/local/lib/long_crypt.so >/etc/ld.so.preload

# Users and fixed passwords (spec fixture). chpasswd has a 1024-byte line limit, so longuser's hash is
# made with perl's crypt() and set with usermod -p; the build fails when there is no hash.
RUN useradd -m -s /bin/bash admin \
 && useradd -m -s /bin/bash jumpuser \
 && useradd -m -s /bin/bash longuser \
 && printf 'admin:canary-7f3a9c\njumpuser:jump-pw-1\n' | chpasswd \
 && hash="$(perl -e 'print crypt("a" x 1023, q{$6$e2esalt$})')" \
 && case "$hash" in '$6$'*) usermod -p "$hash" longuser ;; *) echo "no hash for longuser" >&2; exit 1 ;; esac

# sshd takes the name it is started with as its PAM service, so the link gives sshd-code rules of its
# own: the password, then the verification code.
COPY --from=build /pam_code.so /usr/local/lib/pam_code.so
RUN ln -s sshd /usr/sbin/sshd-code \
 && printf '%s\n' \
      'auth requisite pam_unix.so' \
      'auth required /usr/local/lib/pam_code.so 271828' \
      'account required pam_unix.so' \
      'session required pam_unix.so' >/etc/pam.d/sshd-code

COPY sshd/ /etc/sshd-e2e/
COPY entrypoint.sh /usr/local/bin/e2e-entrypoint
RUN chmod 0755 /usr/local/bin/e2e-entrypoint

EXPOSE 2201 2202 2203 2204
ENTRYPOINT ["/usr/local/bin/e2e-entrypoint"]
