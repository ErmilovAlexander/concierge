#!/usr/bin/env bash
set -euo pipefail

version=${1:?pass the application version}
shift
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
(( $# > 0 ))
dist="$PWD/dist"
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT

for arch in "$@"; do
  case "$arch" in
    amd64) rpm_arch=x86_64 ;;
    arm64) rpm_arch=aarch64 ;;
    *) printf 'Unsupported Linux architecture %s\n' "$arch" >&2; exit 1 ;;
  esac

  src="$stage/$arch/src"
  payload="$stage/$arch/payload"
  mkdir -p "$src" "$payload"
  tar -xzf "$dist/concierge-linux-$arch.tar.gz" -C "$src"
  install -d "$payload/etc/concierge" "$payload/usr/bin" "$payload/usr/lib/systemd/system" \
    "$payload/usr/lib/sysusers.d" "$payload/usr/share/doc/concierge/ansible"
  install -d -m 0700 "$payload/etc/concierge/credentials"
  install -m 0755 "$src/bin/secret-manager" "$src/bin/conciergectl" "$payload/usr/bin/"
  install -m 0644 "$src/deploy/linux/concierge.env.example" "$payload/etc/concierge/"
  sed 's@/usr/local/bin/secret-manager@/usr/bin/secret-manager@' "$src/deploy/linux/concierge.service" \
    > "$payload/usr/lib/systemd/system/concierge.service"
  chmod 0644 "$payload/usr/lib/systemd/system/concierge.service"
  install -m 0644 "$src/deploy/linux/concierge.sysusers" "$payload/usr/lib/sysusers.d/concierge.conf"
  install -m 0644 "$src/docs/linux-install.md" "$src/docs/ansible.md" "$payload/usr/share/doc/concierge/"
  install -m 0644 "$src/deploy/ansible/"* "$payload/usr/share/doc/concierge/ansible/"

  deb="$stage/$arch/deb"
  cp -a "$payload" "$deb"
  mkdir -p "$deb/DEBIAN"
  install -m 0644 "$src/LICENSE" "$deb/usr/share/doc/concierge/copyright"
  install -m 0755 deploy/linux/debian/* "$deb/DEBIAN/"
  printf '%s\n' '/etc/concierge/concierge.env.example' > "$deb/DEBIAN/conffiles"
  cat > "$deb/DEBIAN/control" <<CONTROL
Package: concierge
Version: $version-1
Architecture: $arch
Maintainer: Alexander Ermilov <16379865+ErmilovAlexander@users.noreply.github.com>
Section: admin
Priority: optional
Depends: systemd (>= 252), init-system-helpers, ca-certificates
Suggests: postgresql
Homepage: https://github.com/ErmilovAlexander/concierge
Description: Concierge secret manager and CLI
 PostgreSQL-backed encrypted secret storage with a built-in web console,
 HTTPS and gRPC APIs, and a native administration CLI.
CONTROL
  dpkg-deb --root-owner-group --build "$deb" "$dist/concierge_${version}-1_${arch}.deb"

  install -D -m 0644 "$src/LICENSE" "$payload/usr/share/licenses/concierge/LICENSE"
  rpmbuild -bb --target "$rpm_arch" --define "_topdir $stage/$arch/rpm" \
    --define "concierge_version $version" --define "concierge_payload $payload" \
    deploy/linux/concierge.spec
  cp "$stage/$arch/rpm/RPMS/$rpm_arch/concierge-$version-1.$rpm_arch.rpm" "$dist/"
done
