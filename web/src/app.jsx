import React, { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import './style.css';

const shamir = 'SEAL_MODE_SHAMIR';
const kms = 'SEAL_MODE_KMS_V2';
const roles = [['ROLE_READER', 'Чтение'], ['ROLE_WRITER', 'Запись'], ['ROLE_ADMIN', 'Администратор проекта']];
const tabs = [['secrets', 'Секреты'], ['engines', 'Логины и сертификаты'], ['grants', 'Доступ'], ['audit', 'Аудит']];
const secretURL = (project, name) => '/v1/projects/' + project + '/secrets/' + encodeURIComponent(name);
const date = value => new Date(value).toLocaleString('ru');
const toBytes = value => btoa(Array.from(new TextEncoder().encode(value), byte => String.fromCharCode(byte)).join(''));
const toText = value => new TextDecoder('utf-8', { fatal: true }).decode(Uint8Array.from(atob(value), ch => ch.charCodeAt(0)));

async function call(path, method = 'GET', body) {
  const response = await fetch(path, { method, cache: 'no-store',
    headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body) });
  if (!response.ok) {
    const data = await response.json().catch(() => ({}));
    throw new Error(data.message || (response.status === 401 ? 'Войдите в систему' : 'Запрос не выполнен (' + response.status + ')'));
  }
  return response.status === 204 ? {} : response.json();
}

function Action({ children, onClick, kind = 'quiet', type = 'button', disabled }) {
  return <button className={kind} type={type} onClick={onClick} disabled={disabled}>{children}</button>;
}

function DoorMark() {
  return <span className="door-mark" aria-hidden="true">
    <span className="door-panel"><span className="door-lock" /></span>
  </span>;
}

function SignIn() {
  return <main className="entry">
    <div className="entry-content">
      <h1>Управление секретами</h1>
      <p>Войдите через систему единого входа вашей организации.</p>
      <a className="primary entry-action" href="/auth/login">
        Войти через SSO <span aria-hidden="true">→</span>
      </a>
    </div>
    <div className="entry-art" aria-hidden="true"><DoorMark /></div>
  </main>;
}

function App() {
  const [system, setSystem] = useState(null);
  const [session, setSession] = useState(undefined);
  const [error, setError] = useState('');
  const [pending, setPending] = useState(false);
  async function run(action) {
    setPending(true);
    setError('');
    try { await action(); } catch (e) { setError(e.message); }
    finally { setPending(false); }
  }
  const refresh = () => call('/v1/system').then(setSystem);
  useEffect(() => {
    refresh().catch(e => setError(e.message));
    call('/auth/me').then(setSession).catch(() => setSession(null));
  }, []);
  return <>
    <header className="top"><div className="brand"><DoorMark />Консьержка</div>
      <div className="top-actions">
        {system && <span role="status" className={'health ' + (system.sealed ? 'sealed' : '')}>
          {!system.initialized ? 'Не настроена' : system.sealed ? 'Запечатана' : 'Распечатана'}
        </span>}
        {session && <Action onClick={() => run(async () => { await call('/auth/logout', 'POST'); location.assign('/'); })}>Выйти</Action>}
      </div>
    </header>
    {error && <div className="error" role="alert">{error}</div>}
    {session === undefined ? <p className="center" role="status">Загрузка…</p> :
      !session ? <SignIn /> :
      !system ? <main className="setup"><Action onClick={() => run(refresh)}>Обновить статус</Action></main> :
      !system.initialized || system.sealed ? <Setup {...{ system, setSystem, session, run, pending, refresh }} /> :
      <Dashboard {...{ session, run, pending }} namespaceDiscovery={system.namespaceDiscovery} />}
  </>;
}

function Setup({ system, setSystem, session, run, pending, refresh }) {
  const [mode, setMode] = useState(shamir);
  const [setup, setSetup] = useState(null);
  if (!session.admin) return <main className="setup"><h1>{system.initialized ? 'Реплика запечатана' : 'Требуется инициализация'}</h1>
    <p>Попросите администратора выполнить настройку.</p><Action onClick={() => run(refresh)}>Обновить статус</Action></main>;
  if (setup) {
    const savePart = (share, index) => {
      const file = URL.createObjectURL(new Blob([share + '\n'], { type: 'text/plain' }));
      const link = document.createElement('a');
      link.href = file;
      link.download = 'unseal-part-' + (index + 1) + '.txt';
      link.click();
      setTimeout(() => URL.revokeObjectURL(file), 1000);
    };
    return <main className="setup"><h1>Сохраните доли ключа</h1>
      <p>Передайте каждый файл отдельному администратору. Для распечатывания соберите кворум из {setup.system.threshold} долей.</p>
      <ol className="shares">{setup.shares.map((share, index) => <li key={index}><code>{share}</code>
        <Action onClick={() => savePart(share, index)}>Скачать</Action></li>)}</ol>
      <form onSubmit={event => {
        event.preventDefault();
        run(async () => {
          const result = await call('/v1/system/confirm', 'POST', { setupId: setup.setupId, shares: setup.shares.slice(0, setup.system.threshold) });
          setSetup(null);
          setSystem(result);
        });
      }}>
        <label className="check"><input type="checkbox" required /> Доли сохранены и переданы администраторам</label>
        <Action kind="primary" type="submit" disabled={pending}>Завершить настройку</Action>
      </form>
    </main>;
  }
  if (!system.initialized) return <main className="setup"><h1>Первый запуск</h1>
    {system.pending && <p>Есть незавершённая настройка. Повторное создание выпускает новый набор долей.</p>}
    <form onSubmit={event => {
      event.preventDefault();
      const data = new FormData(event.currentTarget);
      run(async () => {
        const result = await call('/v1/system/initialize', 'POST', mode === shamir ?
          { mode, shares: Number(data.get('shares')), threshold: Number(data.get('threshold')) } : { mode });
        if (result.shares.length) setSetup(result);
        else setSystem(result.system);
      });
    }}>
      <label>Режим распечатывания<select value={mode} onChange={event => setMode(event.target.value)}>
        <option value={shamir}>Кворум Шамира</option>
        <option value={kms} disabled={!system.kmsConfigured}>Kubernetes KMS v2</option>
      </select></label>
      {mode === shamir && <div className="two"><label>Число долей<input name="shares" type="number" min="2" max="16" defaultValue="5" required /></label>
        <label>Порог<input name="threshold" type="number" min="2" max="16" defaultValue="3" required /></label></div>}
      <Action kind="primary" type="submit" disabled={pending}>{mode === shamir ? 'Создать ключи' : 'Инициализировать через KMS'}</Action>
    </form>
  </main>;

  return <main className="setup"><h1>Распечатывание</h1>
    {system.mode === shamir ? <>
      <p>На этой реплике собрано {system.progress} из {system.threshold} долей.</p>
      <progress value={system.progress} max={system.threshold} aria-label="Собрано долей" />
      <form onSubmit={event => {
        event.preventDefault();
        const form = event.currentTarget;
        const share = new FormData(form).get('share').trim();
        form.reset();
        run(async () => setSystem(await call('/v1/system/unseal', 'POST', { share })));
      }}><label>Доля ключа<input name="share" type="password" autoComplete="off" required /></label>
        <Action type="submit" kind="primary" disabled={pending}>Передать долю</Action></form>
    </> : <p>Ожидание восстановления ключа через KMS.</p>}
    <Action onClick={() => run(refresh)} disabled={pending}>Обновить статус</Action>
  </main>;
}

function Dashboard({ session, run, pending, namespaceDiscovery }) {
  const [projects, setProjects] = useState([]);
  const [selected, setSelected] = useState('');
  const [tab, setTab] = useState('secrets');
  const [create, setCreate] = useState(false);
  const [namespaces, setNamespaces] = useState(null);
  async function loadProjects() {
    const result = await call('/v1/projects');
    setProjects(result.projects);
    return result.projects;
  }
  useEffect(() => { run(async () => {
    const rows = await loadProjects();
    if (rows.length) {
      setSelected(rows[0].id);
      setTab(rows[0].suspendedAt ? 'audit' : 'secrets');
    }
  }); }, []);
  function toggleCreate() {
    setCreate(!create);
    if (create || !namespaceDiscovery) return;
    setNamespaces(null);
    run(async () => {
      const active = [];
      let cursor = '';
      do {
        const page = await call('/v1/namespaces?pageToken=' + encodeURIComponent(cursor));
        active.push(...page.namespaces);
        cursor = page.nextPageToken;
      } while (cursor);
      setNamespaces(active.sort());
    });
  }
  const project = projects.find(item => item.id === selected);
  return <div className="layout">
    <aside><div className="aside-head"><h2>Проекты</h2>{session.admin && <Action onClick={toggleCreate}>{create ? 'Закрыть' : '+ Проект'}</Action>}</div>
      {create && <form onSubmit={event => {
        event.preventDefault();
        const data = Object.fromEntries(new FormData(event.currentTarget));
        run(async () => { const next = await call('/v1/projects', 'POST', data); await loadProjects(); setSelected(next.id); setCreate(false); });
      }}>
        <label>Имя<input name="name" required /></label><label>Окружение<input name="environment" required /></label>
        <label>Namespace{namespaceDiscovery ?
          <select name="namespace" required defaultValue="" disabled={!namespaces?.length}>
            <option value="">{namespaces === null ? 'Загрузка из Kubernetes…' : namespaces.length ? 'Выберите namespace' : 'Нет активных namespace'}</option>
            {namespaces?.map(name => <option key={name}>{name}</option>)}
          </select> : <input name="namespace" required />}</label>
        <Action kind="primary" type="submit" disabled={pending || (namespaceDiscovery && !namespaces?.length)}>Создать</Action>
      </form>}
      <nav aria-label="Проекты">{projects.map(item => <button type="button" key={item.id} aria-pressed={item.id === selected} className={'project ' + (item.id === selected ? 'current' : '')}
        onClick={() => { setSelected(item.id); setTab(item.suspendedAt ? 'audit' : 'secrets'); }}>
        <strong>{item.name}</strong><small>{item.environment} / {item.namespace}{item.suspendedAt && ' · Приостановлен'}</small>
      </button>)}</nav>
    </aside>
    <main className="workspace">{project ? <>
      <div className="project-title"><div><p className="muted">{project.environment} / {project.namespace}</p><h1>{project.name}</h1></div>
        <div><small title="Идентификатор проекта">{project.id}</small>
          {session.admin && <Action disabled={pending} onClick={() => {
            const suspended = !project.suspendedAt;
            if (suspended && !window.confirm('Приостановить чтение и запись секретов проекта?')) return;
            run(async () => {
              await call('/v1/projects/' + selected + '/suspension', 'PUT', { suspended });
              await loadProjects();
              if (suspended) setTab('audit');
            });
          }}>{project.suspendedAt ? 'Возобновить' : 'Приостановить'}</Action>}
        </div></div>
      {project.suspendedAt && <p role="status">Проект приостановлен с {date(project.suspendedAt)}.</p>}
      <nav className="tabs" aria-label="Разделы проекта">{tabs.filter(([id]) => !project.suspendedAt || id === 'grants' || id === 'audit').map(([id, label]) => <button type="button" aria-pressed={tab === id} className={tab === id ? 'current' : ''} key={id}
        onClick={() => setTab(id)}>{label}</button>)}</nav>
      {!project.suspendedAt && tab === 'secrets' && <Secrets key={selected} project={selected} {...{ run, pending }} />}
      {!project.suspendedAt && tab === 'engines' && <Engines key={selected} project={selected} {...{ run, pending }} />}
      {tab === 'grants' && <Grants key={selected} project={selected} {...{ run, pending }} />}
      {tab === 'audit' && <Audit key={selected} project={selected} {...{ run, pending }} />}
    </> : <h1>Выберите проект</h1>}</main>
  </div>;
}

function Secrets({ project, run, pending }) {
  const [secrets, setSecrets] = useState([]);
  const [cursor, setCursor] = useState('');
  const [active, setActive] = useState('');
  const [versions, setVersions] = useState([]);
  const [versionCursor, setVersionCursor] = useState('0');
  const [shown, setShown] = useState(null);
  const [edit, setEdit] = useState(false);
  async function load(after = '') {
    const result = await call('/v1/projects/' + project + '/secrets?afterName=' + encodeURIComponent(after));
    setSecrets(rows => after ? [...rows, ...result.secrets] : result.secrets);
    setCursor(result.nextAfterName);
  }
  async function select(name) {
    setShown(null);
    const result = await call(secretURL(project, name) + '/versions');
    setActive(name);
    setVersions(result.versions);
    setVersionCursor(result.nextBeforeVersion);
  }
  async function loadVersions() {
    const result = await call(secretURL(project, active) + '/versions?beforeVersion=' + versionCursor);
    setVersions(rows => [...rows, ...result.versions]);
    setVersionCursor(result.nextBeforeVersion);
  }
  function changeVersion(row, action) {
    if (action === 'destroy' && !window.confirm('Безвозвратно уничтожить версию v' + row.number + ' в хранилище?')) return;
    const url = secretURL(project, active) + '/versions/' + row.number;
    run(async () => {
      await call(action === 'delete' ? url : url + '/' + action, action === 'delete' ? 'DELETE' : 'POST');
      await select(active);
    });
  }
  useEffect(() => { run(load); }, [project]);
  return <section><div className="section-head"><h2>Секреты</h2>
    <Action onClick={() => { setShown(null); setActive(''); setEdit(!edit); }}>{edit ? 'Закрыть форму' : '+ Секрет'}</Action></div>
    {edit && <form className="panel" key={active || 'new'} onSubmit={event => {
      event.preventDefault();
      const form = event.currentTarget;
      const data = new FormData(form);
      form.reset();
      run(async () => {
        await call(secretURL(project, data.get('name')) + '/value', 'PUT', {
          value: toBytes(data.get('value')), expectedVersion: active ? versions[0]?.number : '0',
          ttlSeconds: Number(data.get('ttlSeconds')),
        });
        await load();
        await select(data.get('name'));
        setEdit(false);
      });
    }}>
      <label>Имя<input name="name" defaultValue={active} readOnly={!!active} required pattern="[a-z0-9-]+" /></label>
      <label>Значение<textarea name="value" autoComplete="off" spellCheck="false" required /></label>
      <label>Срок действия в секундах<input name="ttlSeconds" type="number" min="1" max="2678400" step="1" placeholder="Бессрочно" /></label>
      <Action kind="primary" type="submit" disabled={pending}>Сохранить версию</Action>
    </form>}
    <div className="split"><div className="panel list">
      {secrets.length === 0 && <p className="muted">В проекте пока нет секретов.</p>}
      {secrets.map(row => <button type="button" key={row.name} aria-pressed={active === row.name} className={'row ' + (active === row.name ? 'current' : '')}
        onClick={() => { setEdit(false); run(() => select(row.name)); }}><strong>{row.name}</strong><span>v{row.currentVersion}</span></button>)}
      {cursor && <Action onClick={() => run(() => load(cursor))}>Ещё</Action>}
    </div>
    {active && <div className="panel"><div className="section-head"><h3>{active}</h3>
      <Action onClick={() => { setShown(null); setEdit(true); }}>Новая версия</Action></div>
      {versions.map((row, i) => {
        const expired = row.expiresAt && Date.parse(row.expiresAt) <= Date.now();
        return <div className="version" key={row.number}>
        <span><strong>v{row.number}</strong> {date(row.createdAt)} <small>{row.encryptionSuite}</small> {row.rolledBackFrom !== '0' && <small>из v{row.rolledBackFrom}</small>}
          {row.destroyed ? <small>Уничтожена</small> : row.deletedAt && <small>Удалена</small>}
          {row.expiresAt && <small>{expired ? 'Истекла' : 'Действует до'} {date(row.expiresAt)}</small>}</span>
        <div className="version-actions">
        {!row.deletedAt && !row.destroyed && !expired && <Action onClick={() => run(async () => {
          if (shown?.number === row.number) { setShown(null); return; }
          const result = await call(secretURL(project, active) + '/value?version=' + row.number);
          let value;
          try { value = toText(result.value); } catch { value = 'Base64: ' + result.value; }
          setShown({ number: row.number, value });
        })}>{shown?.number === row.number ? 'Скрыть' : 'Показать'}</Action>}
        {i !== 0 && !row.deletedAt && !row.destroyed && !expired && <Action onClick={() => run(async () => {
          await call(secretURL(project, active) + '/rollback', 'POST', { version: row.number, expectedVersion: versions[0].number });
          await load(); await select(active);
        })}>Откатить</Action>}
        {!row.destroyed && (!row.deletedAt || !expired) && <Action disabled={pending} onClick={() => changeVersion(row, row.deletedAt ? 'restore' : 'delete')}>
          {row.deletedAt ? 'Восстановить' : 'Удалить'}
        </Action>}
        {row.deletedAt && !row.destroyed && <Action disabled={pending} onClick={() => changeVersion(row, 'destroy')}>Уничтожить</Action>}
        </div>
      </div>; })}
      {versionCursor !== '0' && <Action onClick={() => run(loadVersions)}>Ещё версии</Action>}
      {shown && <pre className="secret-value">{shown.value}</pre>}
    </div>}</div>
  </section>;
}

function Grants({ project, run, pending }) {
  const route = '/v1/projects/' + project + '/grants';
  const [grants, setGrants] = useState([]);
  const load = async () => { const result = await call(route); setGrants(result.grants); };
  useEffect(() => { run(load); }, [project]);
  return <section><h2>Права доступа</h2>
    <form className="panel inline" onSubmit={event => {
      event.preventDefault();
      const data = Object.fromEntries(new FormData(event.currentTarget));
      run(async () => { await call(route, 'PUT', { grant: data }); await load(); });
    }}>
      <label>Идентификатор<input name="principal" placeholder="k8s:namespace:account" required /></label>
      <label>Роль<select name="role">{roles.map(([id, name]) => <option value={id} key={id}>{name}</option>)}</select></label>
      <Action kind="primary" type="submit" disabled={pending}>Назначить</Action>
    </form>
    <div className="panel">{grants.map(grant => <div className="wide-row" key={grant.principal}>
      <strong>{grant.principal}</strong><span>{roles.find(([id]) => id === grant.role)?.[1]}</span>
      <Action onClick={() => run(async () => { await call(route + '?principal=' + encodeURIComponent(grant.principal), 'DELETE'); await load(); })}>Отозвать</Action>
    </div>)}</div>
    <PathGrants project={project} {...{ run, pending }} />
  </section>;
}

function Engines({ project, run, pending }) {
  const [capabilities, setCapabilities] = useState(null);
  const [lease, setLease] = useState(null);
  const [certificate, setCertificate] = useState(null);
  const base = '/v1/projects/' + project;
  const leases = base + '/database/leases';
  useEffect(() => { run(async () => setCapabilities(await call('/v1/engines'))); }, [project]);
  return <section><div className="section-head"><h2>Логины и сертификаты</h2></div>
    <div className="split">
    <div className="panel">
      <h3>Временный логин PostgreSQL</h3>
      {capabilities?.database === false && <p className="muted">Движок PostgreSQL отключён.</p>}
      {capabilities?.database && <>
        <form onSubmit={event => {
          event.preventDefault();
          const ttlSeconds = Number(new FormData(event.currentTarget).get('ttl'));
          run(async () => {
            const next = await call(lease ? leases + '/' + lease.id + '/renew' : leases, 'POST', { ttlSeconds });
            setLease(lease ? { ...lease, expiresAt: next.expiresAt } : next);
          });
        }}>
          <label>TTL, секунд<input name="ttl" type="number" min="5" max="900" defaultValue="120" required /></label>
          <Action type="submit" kind="primary" disabled={pending}>{lease ? 'Продлить' : 'Выдать логин'}</Action>
        </form>
        {lease && <>
          <p>Логин <strong>{lease.username}</strong></p>
          <p>Действует до {date(lease.expiresAt)}</p>
          {lease.password && <label>Пароль<input readOnly value={lease.password} /></label>}
          {lease.password && <Action onClick={() => setLease({ ...lease, password: '' })}>Скрыть пароль</Action>}
          <Action disabled={pending} onClick={() => run(async () => {
            await call(leases + '/' + lease.id, 'DELETE');
            setLease(null);
          })}>Отозвать логин</Action>
        </>}
      </>}
    </div>
    <div className="panel">
      <h3>Клиентский сертификат</h3>
      {capabilities?.pki === false && <p className="muted">Подписывающий CA не настроен.</p>}
      {capabilities?.pki && <>
        <form onSubmit={event => {
          event.preventDefault();
          const input = new FormData(event.currentTarget);
          run(async () => setCertificate(await call(base + '/pki/client', 'POST', {
            csr: input.get('csr'), ttlSeconds: Number(input.get('ttl')),
          })));
        }}>
          <label>Запрос на сертификат (PEM)<textarea name="csr" spellCheck="false" required /></label>
          <label>TTL, секунд<input name="ttl" type="number" min="60" max="3600" defaultValue="600" required /></label>
          <Action type="submit" kind="primary" disabled={pending}>Подписать запрос</Action>
        </form>
        {certificate && <>
          <p>Действует до {date(certificate.expiresAt)}</p>
          <label>Сертификат<textarea readOnly value={certificate.certificate} /></label>
          <label>Цепочка CA<textarea readOnly value={certificate.ca} /></label>
        </>}
      </>}
    </div></div>
  </section>;
}

function PathGrants({ project, run, pending }) {
  const [grants, setGrants] = useState([]);
  const route = '/v1/projects/' + project + '/path-grants';
  const load = async () => setGrants(await call(route));
  useEffect(() => { run(load); }, [project]);
  return <div className="panel">
    <h3>Права на отдельные пути</h3>
    <form onSubmit={event => {
      event.preventDefault();
      const grant = Object.fromEntries(new FormData(event.currentTarget));
      run(async () => { await call(route, 'PUT', grant); await load(); });
    }}>
      <label>Идентификатор<input name="principal" placeholder="k8s:namespace:account" required /></label>
      <label>Точный путь<input name="path" placeholder="kv/test-password" required /></label>
      <label>Роль<select name="role">{roles.slice(0, 2).map(([id, label]) => <option value={id} key={id}>{label}</option>)}</select></label>
      <Action type="submit" kind="primary" disabled={pending}>Назначить</Action>
    </form>
    {grants.map(grant => <div className="wide-row" key={grant.principal + ' ' + grant.path}>
      <strong>{grant.path}</strong><span>{grant.principal} · {roles.find(([id]) => id === grant.role)?.[1]}</span>
      <Action disabled={pending} onClick={() => run(async () => { await call(route, 'DELETE', grant); await load(); })}>Отозвать</Action>
    </div>)}
  </div>;
}

function Audit({ project, run, pending }) {
  const [data, setData] = useState([]);
  const [next, setNext] = useState('');
  const [params, setParams] = useState({});
  async function search(filters, token = '') {
    const query = new URLSearchParams(Object.entries({ ...filters, pageToken: token }).filter(([, value]) => value));
    const reply = await call('/v1/projects/' + project + '/audit?' + query);
    setData(rows => [...(token ? rows : []), ...reply.events.map(item => JSON.parse(item.cloudeventJson))]);
    setNext(reply.nextPageToken);
  }
  useEffect(() => { run(() => search({})); }, [project]);
  return <section><h2>Журнал аудита</h2>
    <form className="panel inline" onSubmit={event => {
      event.preventDefault();
      const filters = Object.fromEntries(new FormData(event.currentTarget));
      if (filters.since) filters.since = new Date(filters.since).toISOString();
      setParams(filters);
      run(() => search(filters));
    }}>
      <label>Пользователь<input name="principal" /></label><label>Действие<input name="action" placeholder="secret.read" /></label>
      <label>Секрет<input name="name" /></label><label>С даты<input name="since" type="datetime-local" /></label>
      <Action kind="primary" type="submit" disabled={pending}>Найти</Action>
    </form>
    <div className="panel audit"><table><thead><tr><th>Время</th><th>Действие</th><th>Пользователь</th><th>Секрет</th><th>Результат</th></tr></thead>
      <tbody>{data.map(event => <tr key={event.id}><td>{date(event.time)}</td><td>{event.data.action}</td>
        <td>{event.data.principal}</td><td>{event.data.name}</td><td>{event.data.outcome}</td></tr>)}</tbody></table>
      {next && <Action onClick={() => run(() => search(params, next))}>Ещё</Action>}
    </div>
  </section>;
}

createRoot(document.getElementById('root')).render(<App />);
