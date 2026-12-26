# Консьержка
Lightweight, HA secrets management service for Kubernetes backed by PostgreSQL. Features Shamir's Secret Sharing, KMS v2 auto-unseal, CloudEvents audit logs, and native integration with ESO, CSI Driver, and VictoriaMetrics.

## 1. Данные, шифрование и API

```mermaid
erDiagram
    PROJECTS ||--o{ SECRETS : contains
    PROJECTS ||--o{ PROJECT_GRANTS : authorizes
    SECRETS ||--|{ SECRET_VERSIONS : has
    PROJECTS o|--o{ AUDIT_LOGS : scopes
    SYSTEM_STATE {
        boolean initialized
        uuid setup_id
        text mode
        bytea verifier
        bytea kms_ciphertext
    }
    PROJECTS {
        uuid id PK
        text name
        text environment
        text namespace
    }
    SECRETS {
        uuid id PK
        uuid project_id FK
        text name
        bigint current_version
    }
    SECRET_VERSIONS {
        uuid secret_id PK
        bigint version PK
        bytea ciphertext
        bytea wrapped_dek
        text encryption_suite
        uuid kek_id
        bigint rolled_back_from
        timestamptz deleted_at
        boolean destroyed
    }
    PROJECT_GRANTS {
        uuid project_id PK
        text principal PK
        smallint role
    }
    AUDIT_LOGS {
        timestamptz recorded_at PK
        uuid event_id PK
        uuid project_id
        jsonb event
    }
```

- **Проекты и окружения.** Уникальная тройка `(name, environment, namespace)` задаёт область доступа. `current_version` защищён от ссылки на отсутствующую версию отложенным внешним ключом. Откат создаёт следующую версию с новым DEK и ссылкой `rolled_back_from`. Клиент может передать `expectedVersion` для защиты от записи поверх параллельного изменения.
- **Envelope Encryption.** Для каждой версии генерируется случайный DEK длиной 32 байта. DEK шифрует секрет, мастер-ключ защищает DEK. AEAD проверяет назначение операции, UUID проекта и секрета и номер версии. Для записи доступен `ENCRYPTION_SUITE=aes-256-gcm` или `ENCRYPTION_SUITE=kuznyechik-mgm`. По умолчанию используется AES. Для MGM из мастер-ключа выводится отдельный ключ оборачивания через HKDF-SHA-256. Алгоритм чтения берётся из строки версии. Переключение конфигурации действует на новые записи, включая откаты.
- **Поколение KEK.** Версия секрета и сессия Vault сохраняют ID поколения KEK. Реплика сверяет свой ключ с актуальным поколением в той же транзакции, где использует его. При загрузке снимка с другим поколением реплика исключается из выдачи. Миграция 4 заполняет ID из существующего `setup_id`, сохраняя значение KEK и доли Shamir.
- **Shamir.** Мастер инициализирует от 2 до 16 частей, показывает их и запрашивает подтверждение кворумом. В БД остаются хеши частей и проверочное значение KEK. При последующем распечатывании части подаются одной реплике. Неполный кворум удаляется из памяти по истечении 10 минут. Инициализация распечатывает первую реплику. Остальным репликам нужен собственный кворум.
- **Auto-Unseal.** `KMS_SOCKET` задаёт абсолютный путь к локальному сокету плагина Kubernetes KMS v2. При инициализации сервис вызывает `Status`, `Encrypt` и контрольный `Decrypt`. В PostgreSQL остаются обёрнутый KEK, идентификатор ключа KMS и аннотации. При старте каждая реплика повторяет `Decrypt` с сохранёнными метаданными. Настройки HSM или облачного KMS задаются у выбранного плагина. [Спецификация Kubernetes KMS](https://kubernetes.io/docs/tasks/administer-cluster/kms-provider/)
- **Контракт.** [Proto3](api/manager/v1/manager.proto) задаёт нативный gRPC и привязки REST. [Swagger](gen/secret-manager.swagger.json) и Go stubs сгенерированы через gRPC-Gateway. Полезная нагрузка `bytes` в REST передаётся base64. Адрес gRPC совпадает с HTTPS-портом. CLI может использовать `grpcurl -proto api/manager/v1/manager.proto` с локальным include-путём для Google API или HTTPS REST. Контроллеры используют сгенерированный gRPC-клиент.

### Жизненный цикл версии KV

Путь к версии имеет вид `/v1/projects/{project_id}/secrets/{name}/versions/{version}`. Удаление (`DELETE`) блокирует чтение и откат к этой версии. Восстановление (`POST` с суффиксом `/restore`) возвращает эту же версию в доступ. Для обеих операций нужна роль `writer` или выше. `POST` с суффиксом `/destroy` требует `admin`, удаляет шифротекст и обёрнутый DEK из текущей БД и сохраняет запись в списке версий и аудите. Ранее созданные резервные копии и архивы WAL могут содержать эти данные до истечения их собственного срока хранения. При удалении текущей версии обычное чтение возвращает `404` до восстановления или записи следующей версии.

## 2. Сервер, доступ и наблюдаемость

[CLI, ограничение доступа и правила эксплуатации](docs/operations.md).

- **PostgreSQL.** `pgxpool` требует одну конечную точку с `sslmode=verify-full`. `goose` применяет встроенные миграции под PostgreSQL advisory lock. Операция работает в savepoint общей транзакции. Бэкенд фиксирует значение и CloudEvent одним коммитом. При отказе проверки операция откатывается до savepoint и результат записывается в аудит. При сбое вставки аудита значение клиенту не выдаётся и запись секрета не фиксируется. Проверки входного формата и ошибки аутентификации до вызова операции возвращаются на уровне API.
- **RBAC.** `reader` читает, `writer` также записывает и откатывает, `admin` управляет доступом и читает аудит проекта. Для workload одновременно проверяются роль и точное совпадение namespace. Доступ получают идентификаторы `k8s:namespace:account`, `spiffe://trust-domain/ns/namespace/sa/account` и `oidc:subject`. OIDC-администраторы из `OIDC_ADMIN_SUBJECTS` создают проекты и управляют инициализацией.
- **Kubernetes и SPIFFE.** TokenReview требует настроенную аудиторию и проверяет, что ответ относится к Kubernetes ServiceAccount. Для SPIRE задайте `SPIFFE_TRUST_DOMAIN` и `SPIFFE_ENDPOINT_SOCKET`. Дополнительный TLS-порт проверяет цепочку X.509-SVID и trust domain через SPIFFE Workload API. Используйте SPIRE registration entries с путём `/ns/<namespace>/sa/<serviceaccount>`. [TokenReview](https://kubernetes.io/docs/reference/access-authn-authz/authentication/) · [Go SPIFFE](https://pkg.go.dev/github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig)
- **Выбор namespace.** При `namespaceDiscovery.enabled: true` (по умолчанию в Helm) форма «+ Проект» загружает активные namespace из API кластера, в котором запущен Concierge. Сервер повторно проверяет выбранный namespace при создании проекта. Список доступен администраторам Concierge. ServiceAccount сервера получает только `get` и `list` для namespace.
- **Аудит и метрики.** У каждого CloudEvent есть ID, время, источник, субъект, действие, результат и, если применимо, проект, имя и версия секрета. В базу и stdout попадает один и тот же JSON. PostgreSQL служит долговременным журналом. Для доставки в SIEM/Kafka подключите сборщик stdout. Событие печатается после коммита, поэтому завершение процесса сразу после коммита может оставить запись только в БД. Миграция создаёт 13 месячных UTC-партиций и default-партицию. Для длительной эксплуатации планируйте создание новых месячных партиций и retention. Метрики и пробы доступны на внутреннем порту 9090.

## 3. Доставка и ротация

| Интеграция | Как работает |
| --- | --- |
| [ESO Webhook](deploy/eso.yaml) | `SecretStore` запрашивает значение через HTTPS и передаёт короткоживущий TokenRequest-токен учётной записи, которой выдали роль `reader`. ESO забирает `$.value`, декодирует base64 и создаёт Kubernetes Secret. Заголовок `X-Secret-Version` и поле `version` отражают версию. Namespace хранилища и workload должны совпадать с областью RBAC. |
| [Secrets Store CSI](deploy/csi.yaml) | DaemonSet принимает вызовы `Mount` через Unix-сокет драйвера. Подписанный подовый токен передаётся менеджеру, который проверяет его через TokenReview. Драйвер получает содержимое и `ObjectVersion` для каждого файла. На Linux секреты монтируются в tmpfs. Пример не задаёт `secretObjects` и отключает синхронизацию в Kubernetes Secret. |
| Ротация | ESO периодически запрашивает текущую версию. Если приложение читает пароль из переменной окружения, для Deployment можно подключить Reloader аннотацией `secret.reloader.stakater.com/reload: app-password`. Для CSI включите [rotation и TokenRequest](deploy/csi-driver-values.yaml). Приложение может перечитывать файл после обновления. CSI обновляет mount и метаданные версии, цикл перезапуска Deployment задаётся отдельно. |

Перед применением замените UUID проекта, namespace и DNS в примерах. Токен для ESO выпускается командой `kubectl -n app create token <service-account> --audience=secret-manager --duration=1h`; запишите его в Secret с меткой `external-secrets.io/type: webhook` и ключом `token`. Для постоянной работы этот Secret должен обновляться раньше срока действия токена. Храните его отдельно для каждого SecretStore. [ESO Webhook](https://external-secrets.io/latest/provider/webhook/) · [CSI rotation](https://secrets-store-csi-driver.sigs.k8s.io/topics/secret-auto-rotation)

### Тестовые приложения

#### Ротация учётных данных PostgreSQL

Команда `postgres-rotation` поддерживает два логина PostgreSQL с одинаковыми правами. Она открывает резервный логин с новым паролем, проверяет запрос к базе и публикует следующую версию `rotation-postgres-credentials` в Concierge с проверкой ожидаемой версии. При ротации новый и предыдущий логины работают одновременно. Для REST используется проверяемый HTTPS и токен ServiceAccount.

В [демонстрационной схеме](deploy/postgres-rotation.sql) ограниченная роль запускает функции только для двух заранее заданных логинов. Подготовьте отдельную [тестовую базу](deploy/postgres-rotation-db.yaml), подключите SQL через ConfigMap `rotation-postgres-init` с файлом `setup.sql` и задайте сертификат в `rotation-postgres-tls`. Выдайте ServiceAccount ротатора `writer`, приложениям `reader` в выбранном проекте. Секрет ротатора содержит TLS DSN PostgreSQL в файле, доступном через `ROTATOR_DSN_FILE`. Параметры приложения приведены в [шаблоне Deployment](deploy/postgres-rotation-workload.yaml).

В режиме `hot` приложение опрашивает Concierge, проверяет новое подключение и заменяет пул без замены пода. Режим `startup` загружает учётные данные при запуске. [Скрипт демонстрации](scripts/rotate-postgres-demo.sh) запускает обновление второго Deployment, дожидается ответа каждого пода с нужной версией и отзывает старый логин после закрытия его соединений. Запускайте скрипт с `--bootstrap` для первой версии. Для прерванного обновления используйте `--resume VERSION` с подтверждённой опубликованной версией. Если публикация не подтверждена, сначала установите актуальную версию через Concierge. До подтверждения сохраните оба логина.

Для постоянных учётных данных создайте отдельную роль PostgreSQL с `LOGIN VALID UNTIL 'infinity'` и сохраните её параметры в отдельном секрете Concierge с полями `username` и `password`. Для приложения укажите имя этого секрета в `CONCIERGE_SECRET_NAME` и назначьте его ServiceAccount чтение только пути `kv/<имя>`. Пример в режиме `startup` загружает сохранённую пару при каждом старте, проверяет запрос к базе и возвращает номер активной версии. Ротатор работает только с `rotation-postgres-credentials`.

Создайте тестовый проект в namespace приложения, запишите секрет `database-password` и выдайте каждому используемому ServiceAccount роль `reader` в этом проекте. Замените UUID, namespace `app` и адрес сервера в манифестах. Для REST и ESO создайте Secret `manager-ca` в namespace приложения с публичным сертификатом CA, который подписал TLS-сертификат сервера.

| Пример | Что делает приложение | Доступ |
| --- | --- | --- |
| [Прямой REST](deploy/demo-direct.yaml) | Периодически делает HTTPS GET. Читает обновляемый Kubernetes-токен из projected volume и выводит в лог номер полученной версии. | `k8s:app:demo-direct`. Приложение само вызывает Concierge. |
| [ESO](deploy/eso.yaml) и [Deployment](deploy/demo-eso-app.yaml) | Читает `APP_PASSWORD` из Kubernetes Secret `app-password`. ESO запрашивает значение у Concierge. | `k8s:app:demo-eso` для короткоживущего токена webhook. |
| [CSI](deploy/csi.yaml) | Проверяет файл `/run/secrets/database-password` и замечает его смену при ротации. | `k8s:app:demo-app`. Запрос выполняет CSI-провайдер от имени монтирующего пода. |

Так же как Concierge, Vault поддерживает прямой API и доставку через CSI. При прямом запросе в Vault приложение сначала обменивает токен ServiceAccount на токен Vault, затем читает секрет с этим токеном. Vault Agent Injector может выполнить вход и записать секрет в файл за приложение. При прямом запросе в Concierge сервер принимает сам короткоживущий токен ServiceAccount и проверяет его через Kubernetes TokenReview. [Vault Kubernetes Auth](https://developer.hashicorp.com/vault/docs/auth/kubernetes) · [Vault Agent Injector](https://developer.hashicorp.com/vault/docs/deploy/kubernetes/injector) · [Vault CSI Provider](https://developer.hashicorp.com/vault/docs/deploy/kubernetes/csi)

### HashiCorp Vault Secrets Operator

Для периодической синхронизации через `VaultStaticSecret` включите `vaultCompat.enabled: true` в Helm. Адаптер использует `tokenReview.enabled: true`, вход Kubernetes в mount `kubernetes` и чтение KV v2 из mount `kv`. [Ресурсы VSO для подключения к Vault](https://developer.hashicorp.com/vault/docs/deploy/kubernetes/vso/sources/vault)

В [примере манифеста](deploy/vault-static-secret.yaml) задайте HTTPS-адрес Concierge и Kubernetes Secret с CA в ключе `ca.crt`. Выдайте `k8s:<namespace>:concierge-vso` роль `reader` на точный путь `kv/<имя секрета>` в нужном проекте. Если VSO должен синхронизировать все секреты проекта, можно выдать роль на проект. В `VaultAuth.spec.kubernetes.role` укажите UUID этого проекта, а в `VaultStaticSecret.spec.path` — `<uuid проекта>/<имя секрета>`. Аудитория ServiceAccount должна совпадать с `tokenReview.audience`.

VSO получает токен Concierge на срок до пяти минут. Каждый запрос чтения повторно проверяет исходный ServiceAccount через Kubernetes TokenReview и применяет RBAC проекта. JSON-объект отдаётся как набор полей, текст как `value`, двоичные данные как `value_base64`. Период обновления задаёт `refreshAfter`. При запечатанном Concierge VSO получает ошибку чтения, последняя синхронизированная копия остаётся доступной в Kubernetes Secret. [KV v2 API](https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v2)

Адаптер поддерживает `VaultStaticSecret` и `VaultDynamicSecret`. Для подключаемого сервиса задайте `mount: dynamic`, `path: creds/<service>`, `revoke: true` и грант `credentials/<service>` на ServiceAccount. Для встроенной роли PostgreSQL используются `mount: database`, `path: creds/readonly` и грант `database/readonly`. Проект берётся из Kubernetes-входа. Оператор получает учётные данные с TTL, при поддержке продлевает их через `sys/leases/renew` и отзывает через `sys/leases/revoke`. [Пример VaultDynamicSecret](deploy/vault-dynamic-secret.yaml), [контракт VSO](https://developer.hashicorp.com/vault/docs/deploy/kubernetes/vso/sources/vault)

### Выбор алгоритма

В Helm задайте `encryptionSuite: kuznyechik-mgm` для «Кузнечика» или `encryptionSuite: aes-256-gcm` для AES. При запуске Go-бинарника используется переменная `ENCRYPTION_SUITE`. После обновления Deployment алгоритм применяется к новым версиям. Предыдущие версии читаются по своему алгоритму. Его можно проверить в колонке версии в UI или в поле `encryptionSuite` ответа API. Откат создаёт новую версию с текущим алгоритмом записи.

## 4. Интерфейс и установка

Для сервера без Kubernetes используйте [Linux-бинарник и службу systemd](docs/linux-install.md). Для автоматизации SSH доступен [режим Ansible в conciergectl](docs/ansible.md).

SPA открывает OIDC Authorization Code Flow с PKCE и nonce. Укажите callback `<oidc.publicOrigin>/auth/callback` у Keycloak, GitLab OIDC или Microsoft Entra ID. Сессия хранится в HTTPS HttpOnly cookie. Доступны мастер настройки, список проектов и секретов, версии, откат, редактирование RBAC и фильтры CloudEvents.

```bash
make test
make lint-chart
make package
docker build -t secret-manager:0.2.1 .
helm upgrade --install manager ./chart -n security --create-namespace -f values.local.yaml
```

Подготовьте `values.local.yaml` на основе [значений чарта](chart/values.yaml). Образ должен быть доступен узлам. В отдельный TLS Secret положите `tls.crt` и `tls.key`. При использовании CSI / ESO сертификат должен покрывать DNS готового сервиса, например `manager-sm.security.svc`. Для браузера сертификат и DNS должны соответствовать `oidc.publicOrigin`.

Ingress и Gateway направляют интерфейс, SSO и операции первого запуска в `manager-sm-setup`. Запросы к данным, включая gRPC, ESO и Vault, поступают в обычный Service с готовыми репликами. При одной реплике браузер может отправлять доли Shamir через публичный маршрут. В HA все доли одного распечатывания отправляйте в конкретный под. Откройте `kubectl -n security port-forward pod/<manager-pod> 18443:8443` и вызовите `POST /v1/system/unseal` с адресом из SAN сертификата, доверенным CA и OIDC-токеном администратора. Повторите операцию для остальных реплик. Публичный `GET /v1/system` описывает реплику, которая ответила на запрос.

Для внешнего доступа включите `ingress.enabled` или `gateway.enabled`. В первом случае укажите IngressClass, DNS-имя, TLS Secret и параметры HTTPS-подключения контроллера к сервису. Во втором случае укажите существующий Gateway или ListenerSet, DNS-имя из сертификата backend-сервиса и ConfigMap с доверенным CA. Чарт создаёт `HTTPRoute` и `BackendTLSPolicy`, которые шифруют трафик между шлюзом и сервисом. [Kubernetes Ingress](https://kubernetes.io/docs/concepts/services-networking/ingress/) · [Gateway API BackendTLSPolicy](https://gateway-api.sigs.k8s.io/reference/api-types/policy/backendtlspolicy/)

Для SSO Штурвала зарегистрируйте [AuthOidcClient](deploy/shturval-oidc.yaml) у провайдера `shturval`. Дождитесь готовности клиента, возьмите issuer из `status.clientInfo.issuerUrl` и используйте Secret из `status.clientSecretRef`. Передайте чарту `oidc.clientID`, `oidc.clientSecretRef`, `oidc.clientSecretKey: client_secret`, `oidc.shturvalCompat: true` и `oidc.publicOrigin` с адресом публикации. Режим требует confidential-клиента и поддержки PKCE S256 со стороны провайдера. Если провайдер использует собственный CA, положите публичный CA в Secret и укажите `oidc.caSecretRef`. Для первоначального доступа укажите точный `sub` администратора в `oidc.adminSubjects`. [Оператор аутентификации Штурвала](https://docs.shturval.tech/ru2/cluster-admin/services/platform-services/cluster-services/shturval-auth/auth-operator/)

Имя `AuthOidcClient` должно быть уникальным среди всех namespace с общим issuer. При переносе в другой namespace зарегистрируйте клиента с новым именем и возьмите оба значения, `client_id` и `client_secret`, из его Secret. Одноимённые ресурсы могут получить один `client_id` с разными секретами. В этом случае `ready: true` у ресурса может сочетаться с ошибкой `invalid_client` при обмене кода. После переключения начните новый вход с главной страницы.

Внешняя БД использует Secret с URI и отдельный Secret с CA. Для автоматического создания БД установите CloudNativePG и включите `cnpg.enabled`. VictoriaMetrics Operator подключается через `metrics.enabled`. Для KMS включите `kms.enabled` и укажите контейнер плагина с сокетом в `/var/run/kms`. ServiceMonitor другого оператора не требуется. [CloudNativePG TLS](https://cloudnative-pg.io/docs/devel/certificates/)

### Обновление и резервные копии

При запуске сервер до минуты ждёт временно недоступный PostgreSQL. Отказ проверки TLS и неверные учётные данные останавливают запуск. Для реплики с базой на локальном диске параметры Helm `tolerations` могут увеличить время ожидания восстановления узла при `node.kubernetes.io/not-ready` и `node.kubernetes.io/unreachable`. Задайте оба допуска с эффектом `NoExecute` и подходящим `tolerationSeconds`. Для восстановления ключа после фактического рестарта используйте [Auto-Unseal](docs/linux-install.md#автоматическое-распечатывание). [Taints и tolerations в Kubernetes](https://kubernetes.io/docs/concepts/scheduling-eviction/taint-and-toleration/)

Перед обновлением с 0.1.2 сделайте проверенную копию PostgreSQL и остановите старые реплики. Миграция 4 добавляет обязательный столбец для новых версий и сессий, который старый бинарник не заполняет. В режиме Shamir после запуска введите существующий кворум долей и дождитесь готовности подов. Если нужно вернуться к старому бинарнику без потери новых версий, сначала остановите сервер и откатите миграцию 4 штатной командой Goose с SQL-файлом проекта. Проверьте копию перед изменением схемы.

Для WAL и базовых копий CloudNativePG установите CNPG-I Barman Cloud, создайте `ObjectStore` в namespace базы и задайте его имя в `cnpg.backup.objectStore`. Значение `cnpg.backup.schedule` в формате cron с секундами создаёт `ScheduledBackup`. Политику хранения настройте в `ObjectStore`. [Резервное копирование в CloudNativePG](https://cloudnative-pg.io/plugin-barman-cloud/docs/usage/)

Для PITR установите отдельный Helm-релиз с новым кластером PostgreSQL. Укажите исходные `cnpg.recovery.objectStore` и `cnpg.recovery.serverName`, секрет владельца базы в `cnpg.recovery.ownerSecret` и при необходимости `cnpg.recovery.targetTime`. До переключения трафика проверьте доступ к версиям после распечатывания. Храните кворум Shamir или доступ к ключу KMS, соответствующие копии базы. [Восстановление CloudNativePG](https://cloudnative-pg.io/docs/current/recovery/)

## Точные пути, временные логины и клиентские сертификаты

В разделе **Доступ** администратор проекта может назначить точное правило `kv/<имя>` для чтения или записи. Действующие роли на весь проект продолжают давать доступ ко всем его статическим секретам. Для ограничения конкретного ServiceAccount оставьте ему только правила на нужные пути. Разрешение на `database/readonly` и `pki/client` задаётся отдельно. Администраторы проекта могут использовать оба движка.

Движки доступны через вкладку **Логины и сертификаты** и через аутентифицированные REST-маршруты под `/v1/projects/<UUID>`. `POST /database/leases` с `ttlSeconds` выдаёт отдельный логин и пароль. `POST /database/leases/<id>/renew` возвращает новый срок, а `DELETE /database/leases/<id>` отключает вход. TTL от 5 до 900 секунд, максимальная суммарная жизнь час. Пароль выдаётся при создании. PostgreSQL запрещает новые подключения после истечения срока. Фоновая очистка закрывает оставшиеся сессии и удаляет роль. Для подготовки отдельной целевой базы с группой `concierge_reader` и клиентом `concierge_lease` используйте [SQL движка](deploy/postgres-leases.sql). Укажите Secrets в `engines.leaseSecret` и `engines.leaseCASecret`; TLS DSN должен ссылаться на `sslrootcert=/etc/manager/lease-ca/ca.crt`.

`POST /pki/client` принимает `csr` в PEM и `ttlSeconds` от 60 до 3600. Приватный ключ остаётся у клиента. Сертификат пригоден для клиентского TLS, а идентификатор в SAN вычисляется из проекта и аутентифицированного субъекта. Укажите выделенный CA через `engines.issuerSecret`. Истечение срока ограничивает жизнь сертификата. CRL, OCSP и серверные профили пока отсутствуют.

Динамические движки используют REST Concierge. Адаптер Vault Secrets Operator обслуживает статические KV-запросы.

Для [демонстрационного Job](deploy/engines-demo.yaml) создайте в тестовом проекте секреты `demo-visible` и `demo-private`. ServiceAccount `engines-demo` назначьте правила чтения только на `kv/demo-visible`, `database/readonly` и `pki/client`. Заполните ConfigMap `engines-demo-config` переменными `CONCIERGE_URL`, `CONCIERGE_CA=/trust/ca.crt`, `CONCIERGE_TOKEN_FILE=/identity/token`, `CERTIFICATE_CA=/verify/ca.crt`, `PROJECT_ID` и TLS-адресом тестовой БД в `APP_DATABASE_URL`. Публичный сертификат CA продублируйте в ConfigMap `engines-demo-client-ca`. После снятия паузы Job проверяет чтение и отказ по разным путям, подключение к таблице `rotation_probe`, продление и отзыв логина и цепочку клиентского сертификата. Результат доступен через `kubectl logs job/engines-demo`.

## Transit, PKI и выдача токенов

- **Transit.** `POST /v1/projects/<UUID>/transit/keys/<name>` создаёт AES-256-GCM ключ, `POST` с суффиксом `/rotate` выпускает новую версию. `POST /transit/encrypt/<name>` в проекте принимает `plaintext` в base64 и необязательный `key_version`. `POST /transit/decrypt/<name>` принимает `ciphertext` и возвращает base64-поле `plaintext`. Для операций нужны разные гранты `transit/encrypt/<name>` и `transit/decrypt/<name>`. Создание, просмотр метаданных и ротация доступны администратору проекта. При `vaultCompat.enabled` доступны те же пути под `/v1/transit` с `X-Vault-Token` и обёрткой `data` в ответе. Максимальный размер исходных данных 128 КиБ. Формат ответа Vault-совместимый. Перенос зашифрованных данных между Vault и Консьержкой не поддерживается. [Контракт HashiCorp Transit](https://developer.hashicorp.com/vault/api-docs/secret/transit)
- **Отзыв PKI.** Задайте `engines.revocationOrigin` с публичным HTTPS-адресом выдающего сервиса. CA должен иметь `cRLSign` и Subject Key Identifier. Поддерживаются RSA и ECDSA. Новые сертификаты содержат ссылки на `/v1/pki/crl` и `/v1/pki/ocsp`. Администратор проекта отзывает их через `DELETE /v1/projects/<UUID>/pki/client/<serial>` с шестнадцатеричным серийным номером. Проверку CRL или OCSP должен включить потребитель сертификата. Сертификаты, выданные до появления реестра, получают OCSP-статус `unknown`.
- **Kubernetes.** `POST /v1/projects/<UUID>/kubernetes/token` принимает `ttlSeconds` от 600 до 3600. Укажите целевой ServiceAccount, namespace и аудиторию в `engines.kubernetes`. Helm выдаёт право `serviceaccounts/token` на одну учётную запись. Проект должен быть в её namespace, а вызывающему нужен грант `kubernetes/token`. Выданный токен истекает по времени Kubernetes. Отдельный отзыв токена отсутствует.
- **SSH.** `POST /v1/projects/<UUID>/ssh/sign` принимает `publicKey` Ed25519 в формате OpenSSH и `ttlSeconds` от 60 до 3600. Требуется грант `ssh/client`. `engines.sshCASecret` содержит выделенный Ed25519 CA, а `engines.sshPrincipal` определяет разрешённое имя входа. На принимающих серверах настройте `TrustedUserCAKeys` для этого CA. Сертификаты временные, индивидуальный отзыв SSH пока отсутствует.

## Доставка аудита в SIEM

`auditExport.url` включает доставку CloudEvents через HTTPS POST. При необходимости укажите `auditExport.caSecret` и `auditExport.bearerSecret`. Запись в очередь фиксируется в той же транзакции, что и запись аудита. После ответа `2xx` очередь считает событие принятым. При сетевой ошибке или другом статусе доставка повторяется. Настройте приёмник на ответ `2xx` после долговременной записи и дедупликацию по `Idempotency-Key`. При потере подтверждения одно событие может прийти повторно. Все реплики должны использовать один URL. Очередь старого URL сохраняется при смене получателя, для её выгрузки требуется запустить процесс с прежней настройкой.

## Временные учётные данные внешних сервисов

`engines.services.secret` содержит `config.json` со списком HTTPS-провайдеров. У каждой записи есть `name`, `endpoint`, `renewable` и необязательный `token` для аутентификации Консьержки у провайдера. Укажите `engines.services.privateCA: true`, чтобы использовать `ca.crt` из того же Secret. Провайдер получает запросы только по настроенному адресу.

| Операция провайдера | Запрос | Успешный ответ |
|---|---|---|
| `POST /issue` | `leaseId`, `service`, `ttlSeconds`, `notAfter` | `200` или `201` с `credentials` как объектом строковых полей и `expiresAt` в RFC 3339 |
| `POST /renew` | `leaseId`, `service`, `ttlSeconds`, `notAfter` | `200` с новым `expiresAt` |
| `POST /revoke` | `leaseId`, `service` | `204`, `200` или `404`, если аренда уже отсутствует |

Провайдер должен сам обеспечить истечение учётных данных к `notAfter` и обрабатывать повторные запросы выдачи и отзыва для одного `leaseId`. Консьержка связывает аренду с проектом и вызывающей личностью, хранит срок и идентификатор. Нативный API доступен под `/v1/projects/<UUID>/credentials/<service>/leases` и использует грант `credentials/<service>`. Продление выполняется через `POST /<lease>/renew`, отзыв через `DELETE /<lease>`. Для операторов Kubernetes используется `VaultDynamicSecret` с путём `dynamic/creds/<service>`.

Встроенные провайдеры подключаются отдельными Secret с `config.json`. Для частного CA включите `privateCA` и добавьте `ca.crt`.

- **LDAP/AD.** `engines.ldap.secret` содержит `url`, `mode`, `bindDN`, `password` и `usersDN`. Для `openldap` нужен overlay `dds` с динамическими записями RFC 2589. В `active-directory` срок ограничивается атрибутом `accountExpires`. Учётная запись создаётся отключённой и активируется после установки пароля. Нативный маршрут `/v1/projects/<UUID>/ldap/leases`, грант `ldap/login`. [OpenLDAP DDS](https://www.openldap.org/doc/admin26/overlays.html), [атрибуты AD](https://learn.microsoft.com/en-us/windows/win32/ad/security-properties)
- **MySQL.** `engines.mysql.secret` содержит `address`, `username`, `password`, `readSchema` и `eventSchema`. Сервисная роль должна иметь `CREATE USER`, право выдавать `SELECT` только на `readSchema` и `EVENT` на отдельной `eventSchema`. Движок включает логин после установки правила удаления в MySQL Event Scheduler. Отзыв и истечение запрещают новые подключения, существующие соединения управляются MySQL. Нативный маршрут `/v1/projects/<UUID>/mysql/leases`, грант `database/mysql/readonly`. [CREATE USER](https://dev.mysql.com/doc/refman/8.4/en/create-user.html), [CREATE EVENT](https://dev.mysql.com/doc/refman/8.4/en/create-event.html)

## Сборка релиза

В GitHub Actions запустите `Kubernetes artifacts`, чтобы скачать OCI-архив, Helm-чарт, DEB, RPM, архивы для установки на Linux и CycloneDX SBOM для обеих архитектур. В комплекте есть `SHA256SUMS` и его подпись Cosign. Сверьте подпись и выполните `sha256sum --check SHA256SUMS`. Для установки в кластер импортируйте OCI-образ в доступный ему реестр и укажите его в `image.repository`. [Установка на Linux](docs/linux-install.md) · [Проверка артефактов Cosign](https://docs.sigstore.dev/cosign/verifying/verify/)

В корне отдельного GitHub-репозитория workflows из `.github` выполняют тесты и lint. Ручной workflow `Release` собирает образ, отправляет его в OCI, генерирует CycloneDX SBOM через Syft, подписывает образ и аттестацию Cosign и пакует чарт с digest образа. Чарт отправляется в OCI и подписывается Cosign по собственному digest. Для регистрации этого OCI-репозитория используется [Artifact Hub](https://artifacthub.io/docs/topics/repositories/helm-charts/) и идентификатор из [шаблона](deploy/artifacthub-repo.example.yml). Локальный `make package` не обращается к реестру.

## Воспроизведение проверок

[Сверка с матрицей Jet](docs/jet-secret-management.md) связывает функциональные критерии со статусом реализации, указывает пробелы и описывает запуск замеров KV.

`go test ./...` запускает тесты обоих AEAD, контрольный вектор MGM из RFC 9058, проверку TokenReview и адаптера KMS v2. Для проверки с PostgreSQL задайте `MANAGER_TEST_DSN` и `MANAGER_KMS_TEST_DSN` на разные пустые базы с проверяемым TLS и выполните `go test -v ./internal/manager`. Тесты проверяют миграции, Shamir, две реплики, отказ при устаревшем поколении KEK, чтение AES и MGM, изоляцию namespace, версии, откат, атомарность аудита и восстановление KEK со стендовым KMS. Дополнительная пустая база `MANAGER_RESTORE_TEST_DSN` включает проверку `pg_dump` и `pg_restore` с чтением AES и MGM после ввода исходных долей. [RFC 7801](https://www.rfc-editor.org/rfc/rfc7801) · [RFC 9058](https://www.rfc-editor.org/rfc/rfc9058)

Для обновления stubs и Swagger после правки Protobuf используйте `make generate` с protoc 33.2. В PATH должны быть `protoc-gen-go` v1.36.11, `protoc-gen-go-grpc` v1.6.0 и генераторы `protoc-gen-grpc-gateway` и `protoc-gen-openapiv2` v2.27.3.
