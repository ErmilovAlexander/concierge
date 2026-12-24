# Эксплуатация Консьержки

## CLI и доступ

Соберите CLI из корня репозитория командой `go build -o bin/ ./cmd/conciergectl`. Задайте `CONCIERGE_ORIGIN` с адресом HTTPS и `CONCIERGE_TOKEN_FILE` с путём к файлу OIDC-токена для клиента Консьержки или токена Kubernetes с её audience. Для внутреннего центра сертификации задайте `CONCIERGE_CA` с путём к PEM-сертификату.

```sh
conciergectl projects
conciergectl list "$project"
conciergectl put --ttl 8h "$project" service-password < password.txt
conciergectl put --if-version 1 "$project" service-password < password.txt
conciergectl versions "$project" service-password
conciergectl get "$project" service-password 2
conciergectl audit "$project"
conciergectl suspend "$project"
conciergectl resume "$project"
```

`put` без `--if-version` создаёт секрет, если имя свободно. Для обновления укажите ожидаемую текущую версию. `get` пишет исходные байты значения в stdout.

Для групп задайте `oidc.groupsClaim` в Helm и при необходимости `oidc.groupsScope`. Провайдер идентификации должен включить строковый массив групп в проверяемый токен. Команда `conciergectl group "Release Engineering"` выдаёт principal, который можно указать в правах проекта или точного пути. TTL браузерной сессии с группами ограничен пятью минутами, для bearer-токенов срок определяется IdP. Групповые права действуют внутри назначенных проектов. Список глобальных администраторов проверяется по OIDC subject.

## Границы приостановки и срока действия

Приостановка обновляет проект в PostgreSQL. Все реплики применяют её к чтению, записи и выдаче новых учётных данных. Администратор сохраняет доступ к правам, журналу и отзыву. Ранее выданные пароли и сертификаты действуют до отзыва в целевом сервисе или окончания их TTL.

Для новой версии KV введите срок в UI, передайте `ttlSeconds` в REST или `--ttl` в CLI. Диапазон от одной секунды до 31 дня. Пустое значение означает бессрочную версию. После истечения API прекращает выдачу значения, в том числе через Vault-совместимый KV, ESO и CSI. Выполненный заранее откат наследует дату истечения исходной версии. Значения, которые приложения уже получили, остаются в их распоряжении.

## Эксплуатационные риски Vault и решения в Консьержке

| Сценарий | Решение |
|---|---|
| Лимит Vault по IP применяется на каждой реплике, а общий прокси может объединять много клиентов под одним адресом. [Квоты Vault](https://developer.hashicorp.com/vault/docs/concepts/resource-quotas) | Независимые лимиты по IP до проверки токена и по principal после проверки. Оба лимита локальны для реплики. Трафик за общим NAT разделяет лимит источника. |
| Доверие к переадресованному адресу зависит от настроенного списка прокси. [TCP listener Vault](https://developer.hashicorp.com/vault/docs/configuration/listener/tcp) | API применяет CIDR к адресу TCP-клиента. Для явно заданных доверенных прокси используется ближайший к серверу недоверенный адрес из `X-Forwarded-For`. |
| Если ни одно устройство аудита Vault не принимает запись, Vault останавливает обслуживание затронутых запросов. [Аудит Vault](https://developer.hashicorp.com/vault/docs/audit) | Операция с секретом и запись полного события выполняются в одной транзакции PostgreSQL. Доставка в SIEM читает очередь из базы, повторяет отправку до подтверждения и использует идентификатор CloudEvents для дедупликации. При недоступности PostgreSQL операция с секретом отклоняется. Сбой SIEM увеличивает очередь и расход места в БД. |
| Большое число lease загружает хранилище, а ошибка целевой системы мешает отзыву. [Лимиты lease в Vault](https://developer.hashicorp.com/vault/docs/configuration/prevent-lease-explosions) · [Ошибки отзыва Vault](https://developer.hashicorp.com/vault/tutorials/monitoring/troubleshoot-irrevocable-leases) | Движки временных учётных данных используют ограничение выдачи, TTL и повторные попытки отзыва для поддерживаемых провайдеров. Приостановка конкретного проекта прекращает новую выдачу и продления. Состояние ранее выданных учётных данных зависит от возможностей целевого сервиса. |

Helm-параметры `admission.allowedCIDRs`, `admission.trustedProxies`, `admission.ratePerIP`, `admission.ratePerIdentity` и `admission.burst` применяются ко входным HTTP/gRPC соединениям. Списки пусты, а лимиты отключены по умолчанию. При включении лимитов укажите запросы в секунду и размер всплеска. При отказах проверьте `secret_manager_security_rejections_total`. Отказы до авторизации записываются с лимитом 20 событий в секунду на реплику. Метрика также считает пропуски аудита и ошибки записи. Системный журнал доступен глобальному администратору через `GET /v1/system/audit` или `conciergectl audit`.

Для выборочного экспорта задайте `auditExport.policyConfigMap` с файлом `policy.json`. Политика применяется к новым событиям очереди при запуске сервера. Пример экспортирует только отказы входа выбранных каналов и исключает события OIDC.

```json
{
  "detail": "minimal",
  "includeProjects": ["system"],
  "includeActions": ["security.reject.http", "security.reject.grpc", "security.reject.oidc"],
  "excludeActions": ["security.reject.oidc"],
  "includeOutcomes": ["Unauthenticated", "PermissionDenied"]
}
```

`minimal` скрывает principal, путь и номер версии в доставляемом событии. Фильтры включения объединяются по И, исключение имеет приоритет. Журнал PostgreSQL и stdout получают полный CloudEvent.
