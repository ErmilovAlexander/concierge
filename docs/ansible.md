# Ansible и SSH через Консьержку

Установите `conciergectl` на управляющий Linux-хост с Ansible и OpenSSH. CLI обращается к одному HTTPS API при установке сервера через Helm или systemd. Укажите адрес в `CONCIERGE_ORIGIN`. Для bearer-аутентификации используйте `CONCIERGE_TOKEN_FILE` и при необходимости `CONCIERGE_CA` с PEM CA. Ansible в Kubernetes может использовать projected token ServiceAccount с аудиторией TokenReview. На Linux для автоматизации подходит X.509-SVID через локальный SPIRE Agent. Укажите `CONCIERGE_SPIFFE_SOCKET=unix:///run/spire/agent.sock`, `CONCIERGE_SPIFFE_SERVER_ID` с ожидаемым ID сервера и SPIFFE-порт сервера в `CONCIERGE_ORIGIN`. ID клиента с путём `/ns/<namespace>/sa/<account>` должен соответствовать namespace проекта и выданному гранту. Для администрирования CLI принимает проверяемый OIDC ID-токен клиента Консьержки.

Для первой проверки скопируйте `deploy/ansible/inventory.ini.example` в `inventory.ini` и укажите свой Linux-хост. Вместо `site.yml` можно запустить `deploy/ansible/smoke.yml`. Он проверит подключение и запуск Python на целевой машине.

## Учётные данные из KV

Для существующего Linux-пользователя сохраните секрет с `username` и одним или обоими полями `password` и `privateKey`. Поле `privateKey` содержит приватный ключ OpenSSH без парольной фразы. Выдайте управляющему клиенту право чтения точного пути `kv/linux-login`.

```sh
conciergectl put "$project" linux-login < credentials.json
conciergectl ansible --mode kv --secret linux-login "$project" -- -i inventory.ini site.yml
```

При наличии обоих полей OpenSSH использует те методы, которые требует принимающий сервер, в том числе `AuthenticationMethods publickey,password`. Для парольного входа установите поставщик пароля, поддерживаемый вашим `ansible-core` и SSH-плагином. Для доменной учётной записи в `username` укажите имя в формате, который разрешает целевой сервер. [SSH-плагин Ansible](https://docs.ansible.com/projects/ansible-core/devel/collections/ansible/builtin/ssh_connection.html) · [Настройки OpenSSH](https://man.openbsd.org/sshd_config.5)

## Временный логин LDAP или Active Directory

Включите серверный LDAP-движок и выдайте точный грант `ldap/login`. Движок создаёт временного пользователя в выделенном контейнере каталога. Ansible вызывает API один раз перед запуском. По завершении CLI запрашивает отзыв. При потере связи срок контролирует каталог, а сервер повторяет отзыв просроченного lease. `--domain` добавляет суффикс для SSSD с полностью определёнными именами.

```sh
conciergectl ansible --mode ldap --domain corp.example.org --ttl 15m --timeout 10m \
  "$project" -- -i inventory.ini site.yml
```

На Linux пользователь должен разрешаться через NSS/SSSD и проходить правила PAM, SSH и GPO. Проверьте это в вашей политике доступа. Для Active Directory можно использовать отображение SID в UID/GID через SSSD. В OpenLDAP динамический движок создаёт `inetOrgPerson` с `uid`. Для входа в Linux ему требуется настроенное отображение POSIX-атрибутов в каталоге. Для уже заведённых POSIX-учёток OpenLDAP подходит режим KV. [Интеграция RHEL с AD через SSSD](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/integrating_rhel_systems_directly_with_windows_active_directory/connecting-rhel-systems-directly-to-ad-using-sssd_integrating-rhel-systems-directly-with-active-directory)

## Временный SSH-сертификат

Настройте SSH CA Консьержки и principal входа. На целевых серверах добавьте публичный CA в `TrustedUserCAKeys`. Указанный Linux-пользователь должен существовать локально либо разрешаться через каталог. Выдайте управляющему клиенту грант `ssh/client`.

```sh
conciergectl ansible --mode ssh-cert --user ansible --ttl 15m \
  "$project" -- -i inventory.ini site.yml
```

CLI генерирует одноразовую пару ключей и отправляет на подпись публичную часть. Приватный ключ остаётся у управляющего хоста. Для сопоставления имени входа с отличающимся principal используйте `--principal` вместе с соответствующей настройкой OpenSSH. CLI проверяет ключ и principal сертификата. Сертификат действует до TTL. [OpenSSH TrustedUserCAKeys и AuthorizedPrincipalsFile](https://man.openbsd.org/sshd_config.5)

Keycloak предоставляет OIDC для Консьержки и может федеративно использовать LDAP/AD. Для SSH всё равно нужна учётная запись, которую Linux умеет разрешить и допустить. Для сервера с собственным OIDC/PAM-плагином действуют правила этого плагина. Когда сервис-пользователь уже создан, короткий SSH-сертификат позволяет использовать штатный OpenSSH без передачи пароля в Ansible. [Федерация Keycloak](https://www.keycloak.org/docs/latest/server_admin/#_ldap)

CLI передаёт переменные через временный файл с правами `0600` в закрытом каталоге. На Linux по умолчанию используется `/dev/shm`, если он доступен. Явный путь можно задать в `CONCIERGE_RUNTIME_DIR`. Данные помечаются как буквальные строки Ansible. Файлы удаляются при завершении, в том числе при ошибке playbook. Проверка host key включена. Если задачи или обработчики сами выводят учётные данные, задайте для них `no_log: true`. [Буквальные переменные Ansible](https://docs.ansible.com/projects/ansible-core/devel/playbook_guide/playbooks_advanced_syntax.html#unsafe-or-raw-strings)
