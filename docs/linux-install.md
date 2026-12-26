# Консьержка как служба Linux

Используйте архив `concierge-linux-amd64.tar.gz` или `concierge-linux-arm64.tar.gz` из GitHub Actions. В архиве сервер с встроенной веб-панелью, CLI и unit systemd. Из исходников оба архива собираются командой `make linux-package`. Нужны Linux с systemd 252 или новее, PostgreSQL с TLS и провайдер OIDC. Для Kubernetes используйте существующий Helm-чарт.

## Установка

```sh
tar -xzf concierge-linux-amd64.tar.gz
sudo useradd --system --no-create-home --shell /usr/sbin/nologin concierge
sudo install -m 0755 bin/secret-manager bin/conciergectl /usr/local/bin/
sudo install -d -m 0755 /etc/concierge
sudo install -d -m 0700 /etc/concierge/credentials
sudo install -m 0644 deploy/linux/concierge.env.example /etc/concierge/concierge.env
sudo install -m 0644 deploy/linux/concierge.service /etc/systemd/system/
```

Заполните `/etc/concierge/concierge.env` для вашего адреса и OIDC-клиента. В Keycloak зарегистрируйте конфиденциальный клиент и точный callback `https://<адрес>:8443/auth/callback`. В `OIDC_ADMIN_SUBJECTS` внесите OIDC subject администратора. Общедоступный сертификат разместите по пути `/etc/concierge/server.crt`. PEM цепочка PostgreSQL должна читаться службой по пути, заданному в строке подключения.

Подготовьте файлы от имени root с правами `0600`. systemd передаст службе копии через `LoadCredential`.

| Файл в `/etc/concierge/credentials` | Содержимое |
|---|---|
| `database-url` | DSN PostgreSQL с `sslmode=verify-full` и `sslrootcert` |
| `tls-key` | Приватный ключ для HTTPS |
| `oidc-client-secret` | Секрет OIDC-клиента |

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now concierge.service
sudo journalctl -u concierge.service -n 50
curl -fsS http://127.0.0.1:9090/livez
curl -fsS https://concierge.example.org:8443/v1/system
```

При новой установке откройте веб-панель и выберите режим. `/readyz` возвращает 204, когда служба может выдавать секреты. Пока реплика запечатана, `/livez` и экран распечатывания остаются доступны. Для LDAP и SSH настройте параметры из примера. Файлы ключей и настроек движков должны быть доступны пользователю службы и защищены правами доступа. Для передачи отдельных конфигураций используйте дополнительные systemd `LoadCredential`. [Руководство systemd](https://www.freedesktop.org/software/systemd/man/252/systemd.exec.html)

## Автоматическое распечатывание

Используйте отдельный KMS v2-плагин с внешним KMS или HSM и устойчивой идентичностью для обращения к ключу. На Linux запускайте плагин отдельной службой и укажите абсолютный `KMS_SOCKET` в конфигурации Консьержки. Службе Консьержки нужен доступ к Unix-сокету плагина. При необходимости добавьте в drop-in systemd зависимости `Wants=` и `After=` от unit плагина. В Kubernetes включите `kms.enabled` и настройте `kms.sidecar` в Helm для каждой реплики. [Интерфейс Kubernetes KMS v2](https://kubernetes.io/docs/tasks/administer-cluster/kms-provider/)

При новой установке выберите KMS v2 на этапе инициализации. Для уже инициализированной установки в режиме Shamir сделайте резервную копию PostgreSQL, подключите плагин и обновите все экземпляры Консьержки до версии с командой перехода. После перезапуска при обновлении прежние доли всё ещё работают. Сам переход можно выполнить и на запечатанной реплике.

В Kubernetes REST-маршрут перехода направляется в setup Service, если в чарте включён KMS. Во время поочерёдного обновления реплик направьте команду на конкретный под новой версии с доступом к KMS, даже если этот под ещё не готов выдавать данные. Если Ingress или Gateway отсутствует, используйте прямой доступ к выбранному поду по его TLS-адресу.

```sh
conciergectl status
conciergectl enable-auto-unseal --confirm part-1.txt part-2.txt part-3.txt
conciergectl status
```

Используйте токен глобального администратора и ровно настроенный кворум долей текущего набора. Пример рассчитан на порог три. Имена файлов могут быть любыми. Сервер восстанавливает текущий мастер-ключ, оборачивает его во внешнем KMS, проверяет обратное расшифрование и фиксирует режим вместе с записью аудита. Проекты, версии и поколение ключа сохраняются. После переключения endpoint ручного распечатывания долями закрыт. Прежние доли по-прежнему являются чувствительным материалом, поскольку мастер-ключ тот же.

Подтвердите результат перезапуском одной тестовой реплики и чтением секрета, созданного до перехода. Если при старте плагин или KMS недоступен, реплика остаётся запечатанной и повторяет попытку после восстановления доступности.
