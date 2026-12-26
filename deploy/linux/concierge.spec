%global __os_install_post %{nil}
%global _build_id_links none

Name:           concierge
Version:        %{concierge_version}
Release:        1
Summary:        Concierge secret manager and CLI
License:        Apache-2.0
URL:            https://github.com/ErmilovAlexander/concierge
Requires:       systemd >= 252, ca-certificates
Requires(post): systemd >= 252
Requires(preun): systemd
Requires(postun): systemd
Suggests:       postgresql-server
AutoReqProv:    no

%description
Concierge manages encrypted secrets in PostgreSQL and provides an embedded
web interface, HTTPS and gRPC APIs, and a native administration CLI.

%install
mkdir -p "%{buildroot}"
cp -a "%{concierge_payload}/." "%{buildroot}/"

%post
systemd-sysusers /usr/lib/sysusers.d/concierge.conf || exit 1
if [ "$1" -eq 1 ]; then
    systemctl --root=/ preset concierge.service >/dev/null 2>&1 || :
fi
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || :
fi

%preun
if [ "$1" -eq 0 ]; then
    if [ -d /run/systemd/system ]; then
        systemctl stop concierge.service || :
    fi
    systemctl --root=/ disable concierge.service >/dev/null 2>&1 || :
fi

%postun
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || :
fi

%files
%dir /etc/concierge
%dir %attr(0700,root,root) /etc/concierge/credentials
%config(noreplace) /etc/concierge/concierge.env.example
/usr/bin/secret-manager
/usr/bin/conciergectl
/usr/lib/systemd/system/concierge.service
/usr/lib/sysusers.d/concierge.conf
%license /usr/share/licenses/concierge/LICENSE
%doc /usr/share/doc/concierge
