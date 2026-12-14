import { I18nProvider, LanguageSelect, useI18n, useFormLanguage } from '../shared/i18n';
import { errorMessage } from '../shared/i18n/core';
import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { BrowserRouter, Navigate, Route, Routes, useNavigate, useParams } from 'react-router-dom';
import { Alert, Button, Card, Form, Input, Message, Modal, Popconfirm, Select, Space, Switch, Table, Tag, Typography } from '@arco-design/web-react';
import { AdminShell } from '../widgets/admin-shell';
import { request } from '../shared/api/request';
import { StoragePage } from '../pages/storage';
import { CallsPage, AccessPage } from '../pages/activity';
import { ColabAuthorization, ColabSettings } from '../pages/colab';
import { CloudflareAuthorization, CloudflareCallback } from '../pages/cloudflare';

type Resource = { group?: string; id: number; name: string; type?: string; enabled?: boolean; allow_anonymous?: boolean; proxy_id?: number; upstream_id?: number; prefix?: string; connection_ids?: number[]; expires_at?: string; settings?: string };
type Kind = 'connections' | 'proxies' | 'keys';
const connectionTypes = ['ssh', 'k8s', 'argo', 'rdp', 'mongodb', 'redis', 'mysql', 'postgres', 'sqlite', 'https', 'onepanel', 'cloudflare_mcp', 'colab'];

type ArgoResponse = { status: number; body: string; truncated?: boolean };
type ArgoApplication = { metadata?: { name?: string; namespace?: string }; status?: { sync?: { status?: string }; health?: { status?: string }; operationState?: { phase?: string }; }; spec?: { project?: string; destination?: { namespace?: string } } };

function ArgoPage() {
 const { t } = useI18n();
 const { id } = useParams();
 const navigate = useNavigate();
 const [applications, setApplications] = useState<ArgoApplication[]>([]);
 const [projects, setProjects] = useState<Record<string, unknown>[]>([]);
 const [clusters, setClusters] = useState<Record<string, unknown>[]>([]);
 const [loading, setLoading] = useState(true);
 const [error, setError] = useState('');
 const [active, setActive] = useState<'applications' | 'projects' | 'clusters'>('applications');
 async function load() {
  if (!id) return;
  setLoading(true); setError('');
  try {
   const paths = ['/api/v1/applications', '/api/v1/projects', '/api/v1/clusters'];
   const responses = await Promise.all(paths.map((path) => request.get(`/connections/${id}/argo`, { params: { path } })));
   const parse = (response: { data: { data: ArgoResponse } }) => {
    if (response.data.data.status < 200 || response.data.data.status >= 300) throw new Error(`Argo returned HTTP ${response.data.data.status}`);
    return JSON.parse(response.data.data.body || '{}');
   };
   const [appData, projectData, clusterData] = responses.map(parse);
   setApplications(Array.isArray(appData.items) ? appData.items : []);
   setProjects(Array.isArray(projectData.items) ? projectData.items : []);
   setClusters(Array.isArray(clusterData.items) ? clusterData.items : []);
  } catch (e) { setError(errorMessage(e)); }
  finally { setLoading(false); }
 }
 useEffect(() => { void load(); }, [id]);
 const counts = { applications: applications.length, projects: projects.length, clusters: clusters.length };
 return <div className="argo-page">
  <div className="page-toolbar"><Space><Button onClick={() => navigate('/connections')}>← {t('Connections')}</Button><Typography.Title heading={3} style={{ margin: 0 }}>Argo CD</Typography.Title></Space><Button loading={loading} onClick={() => void load()}>刷新</Button></div>
  {error && <Alert type="error" content={error} style={{ marginBottom: 16 }} />}
  <div className="argo-summary">{(['applications', 'projects', 'clusters'] as const).map((key) => <Card key={key} hoverable className={active === key ? 'argo-summary-card active' : 'argo-summary-card'} onClick={() => setActive(key)}><Typography.Text type="secondary">{key === 'applications' ? 'Applications' : key[0].toUpperCase() + key.slice(1)}</Typography.Text><Typography.Title heading={2}>{counts[key]}</Typography.Title></Card>)}</div>
  <Card title={active === 'applications' ? 'Applications' : active[0].toUpperCase() + active.slice(1)} loading={loading}>
   {active === 'applications' ? <Table rowKey={(row) => row.metadata?.name || ''} data={applications} pagination={false} columns={[{ title: 'Name', render: (_: unknown, row: ArgoApplication) => row.metadata?.name || '-' }, { title: 'Project', render: (_: unknown, row: ArgoApplication) => row.spec?.project || '-' }, { title: 'Sync', render: (_: unknown, row: ArgoApplication) => <Tag color={row.status?.sync?.status === 'Synced' ? 'green' : 'orange'}>{row.status?.sync?.status || 'Unknown'}</Tag> }, { title: 'Health', render: (_: unknown, row: ArgoApplication) => row.status?.health?.status || 'Unknown' }, { title: 'Namespace', render: (_: unknown, row: ArgoApplication) => row.spec?.destination?.namespace || '-' }]} /> : <Table rowKey={(row) => { const item = row as Record<string, unknown>; return String((item.metadata as Record<string, unknown> | undefined)?.name || item.name || item.server || ''); }} data={active === 'projects' ? projects : clusters} pagination={false} columns={[{ title: 'Name', render: (_: unknown, row: Record<string, unknown>) => String((row.metadata as Record<string, unknown> | undefined)?.name || row.name || row.server || '-') }, { title: 'Status', render: (_: unknown, row: Record<string, unknown>) => String((row.connectionState as Record<string, unknown> | undefined)?.status || '-') }, { title: 'Details', render: (_: unknown, row: Record<string, unknown>) => String(row.server || (row.spec as Record<string, unknown> | undefined)?.sourceRepos || '') }]} />}
  </Card>
 </div>;
}

function Login() {
 const { t } = useI18n();
 const [form] = Form.useForm();
 useFormLanguage(form);
 const [loading, setLoading] = useState(false);
 async function submit(values: Record<string, unknown>) {
  setLoading(true);
  try { const { data } = await request.post('/auth/login', values); sessionStorage.setItem('connkit.admin.token', data.data.token); window.location.assign('/connections'); }
  catch (error) { Message.error(errorMessage(error)); }
  finally { setLoading(false); }
 }
 return <div className="login-container"><Card className="login-card"><div className="language-toolbar"><LanguageSelect /></div><Typography.Title heading={3}>{t('ConnKit Admin')}</Typography.Title><Typography.Paragraph>{t('Sign in to manage connections and access keys.')}</Typography.Paragraph><Form form={form} layout="vertical" onSubmit={(values) => { void submit(values); }}><Form.Item field="username" label={t('Username')} rules={[{ required: true }]}><Input autoComplete="username" /></Form.Item><Form.Item field="password" label={t('Password')} rules={[{ required: true }]}><Input.Password autoComplete="current-password" /></Form.Item><Button htmlType="submit" type="primary" long loading={loading}>{t('Sign in')}</Button></Form></Card></div>;
}

function ResourcePage({ kind }: { kind: Kind }) {
 const { t } = useI18n();
 const titles = { connections: t('Connections'), proxies: t('Proxies'), keys: t('API keys') };
 const [rows, setRows] = useState<Resource[]>([]);
 const [connections, setConnections] = useState<Resource[]>([]);
 const [proxies, setProxies] = useState<Resource[]>([]);
 const [loading, setLoading] = useState(false);
 const [visible, setVisible] = useState(false);
 const [saving, setSaving] = useState(false);
 const [editing, setEditing] = useState<Resource>();
 const [revealed, setRevealed] = useState('');
 const [colabID, setColabID] = useState<number>();
 const [oauthID, setOAuthID] = useState<number>();
 const [connectionQuery, setConnectionQuery] = useState('');
 const [connectionType, setConnectionType] = useState('');
 const [connectionStatus, setConnectionStatus] = useState('');
 const [form] = Form.useForm();
 useFormLanguage(form);
 async function load() {
  setLoading(true);
  try {
   const [response, targets, routes] = await Promise.all([request.get(`/${kind}`), request.get('/connections'), request.get('/proxies')]);
   setRows(response.data.data); setConnections(targets.data.data); setProxies(routes.data.data);
  } catch (error) { Message.error(errorMessage(error)); }
  finally { setLoading(false); }
 }
 useEffect(() => { void load(); }, [kind]); // Pages are keyed by resource kind.
 async function open(row?: Resource) {
  let colab;
  if (row?.type === 'colab') {
   try {
    const { data } = await request.get(`/connections/${row.id}/colab/status`);
    colab = data.data.settings;
    colab.default_accelerator ||= 'NONE';
   } catch (error) { Message.error(errorMessage(error)); return; }
  }
  setEditing(row);
  form.resetFields();
  form.setFieldsValue(row ? { ...row, colab, settings: '', expires_at: row.expires_at || '' } : { enabled: true, allow_anonymous: false, connection_ids: [], settings: '{}' });
  setVisible(true);
 }
 async function save(authorize = false) {
  const values = await form.validate();
  setSaving(true);
  try {
   const body = { ...values };
   if (kind !== 'keys') {
    if (body.type === 'colab') body.settings = body.colab;
    else if (body.settings?.trim()) body.settings = JSON.parse(body.settings); else delete body.settings;
    delete body.colab;
    body.proxy_id = body.proxy_id || null; body.upstream_id = body.upstream_id || null;
   } else if (body.expires_at) {
    const expires = new Date(body.expires_at);
    if (Number.isNaN(expires.getTime())) throw new Error(t('Enter a valid expiry timestamp'));
    body.expires_at = expires.toISOString();
   } else { body.expires_at = null; }
   const response = editing ? await request.put(`/${kind}/${editing.id}`, body) : await request.post(`/${kind}`, body);
   if (body.type === 'colab' && body.enabled && (authorize || !editing)) setColabID(response.data.data.id);
   if (kind === 'keys' && !editing) setRevealed(response.data.data.token);
   setVisible(false); await load();
  } catch (error) { Message.error(errorMessage(error)); }
  finally { setSaving(false); }
 }
 async function remove(row: Resource) { try { await request.delete(`/${kind}/${row.id}`); await load(); } catch (error) { Message.error(errorMessage(error)); } }
 const filteredRows = useMemo(() => {
  if (kind !== 'connections') return rows;
  const query = connectionQuery.trim().toLowerCase();
  return rows.filter((row) => {
   const matchesQuery = !query || [row.name, row.group, row.type, String(row.id)].some((value) => value?.toLowerCase().includes(query));
   const matchesType = !connectionType || row.type === connectionType;
   const matchesStatus = !connectionStatus || (connectionStatus === 'enabled' ? row.enabled : !row.enabled);
   return matchesQuery && matchesType && matchesStatus;
  });
 }, [connectionQuery, connectionStatus, connectionType, kind, rows]);
 const columns = [
  { title: t('ID'), dataIndex: 'id', width: 70 }, { title: t('Name'), dataIndex: 'name' },
  ...(kind === 'keys' ? [{ title: t('Prefix'), dataIndex: 'prefix' }, { title: t('Connection IDs'), render: (_: unknown, row: Resource) => row.connection_ids?.join(', ') || t('None') }] : [{ title: t('Type'), dataIndex: 'type' }]),
  ...(kind !== 'proxies' ? [{ title: t('Status'), render: (_: unknown, row: Resource) => <Tag color={row.enabled ? 'green' : 'gray'}>{row.enabled ? t('Enabled') : t('Disabled')}</Tag> }] : []),
  { title: t('Actions'), width: 390, render: (_: unknown, row: Resource) => <Space><Button size="small" onClick={() => open(row)}>{t('Edit')}</Button>{kind === 'connections' && row.type === 'argo' && <Button size="small" onClick={() => window.location.assign(`/argo/${row.id}`)}>{t('Open Argo')}</Button>}{kind === 'connections' && row.type === 'colab' && <Button size="small" onClick={() => setColabID(row.id)}>{t('Authorize')}</Button>}{kind === 'connections' && row.type === 'cloudflare_mcp' && <Button size="small" onClick={() => setOAuthID(row.id)}>{t('Authorize')}</Button>}{kind === 'connections' && <Button size="small" onClick={async () => { try { const { data } = await request.post(`/connections/${row.id}/test`, {}, { timeout: 40000 }); Modal.info({ title: t('Connection test'), okText: t('Done'), content: <pre style={{ whiteSpace: 'pre-wrap' }}>{JSON.stringify(data.data, null, 2)}</pre> }); } catch (e) { Message.error(errorMessage(e)); } }}>{t('Test')}</Button>}<Popconfirm title={kind === 'keys' ? t('Revoke this key?') : t('Delete this configuration?')} onOk={() => remove(row)}><Button size="small" status="danger">{kind === 'keys' ? t('Revoke') : t('Delete')}</Button></Popconfirm></Space> }
 ];
 return <Card>
  {colabID !== undefined && <ColabAuthorization id={colabID} onClose={() => setColabID(undefined)} />}
  {oauthID !== undefined && <CloudflareAuthorization id={oauthID} onClose={() => setOAuthID(undefined)} />}
  <div className="page-toolbar"><Typography.Title heading={4} style={{ margin: 0 }}>{titles[kind]}</Typography.Title><Space wrap>
   {kind === 'connections' && <>
    <Input.Search allowClear value={connectionQuery} onChange={setConnectionQuery} placeholder={t('Search connections')} style={{ width: 220 }} />
    <Select allowClear value={connectionType || undefined} onChange={(value) => setConnectionType(value || '')} placeholder={t('All types')} options={connectionTypes.map((type) => ({ label: type, value: type }))} style={{ width: 150 }} />
    <Select allowClear value={connectionStatus || undefined} onChange={(value) => setConnectionStatus(value || '')} placeholder={t('All statuses')} options={[{ label: t('Enabled'), value: 'enabled' }, { label: t('Disabled'), value: 'disabled' }]} style={{ width: 130 }} />
    {(connectionQuery || connectionType || connectionStatus) && <Button onClick={() => { setConnectionQuery(''); setConnectionType(''); setConnectionStatus(''); }}>{t('Clear filters')}</Button>}
   </>}
   <Button type="primary" onClick={() => open()}>{t('Create')}</Button>
  </Space></div>
  <Alert type="info" content={t('Configure protocol settings and routes, then test a connection. Operations follow your task instructions and target account permissions. See docs/protocols.md for settings and tools.')} style={{ marginBottom: 20 }} />
  <Table rowKey="id" loading={loading} data={filteredRows} columns={columns} scroll={{ x: 700 }} pagination={{ pageSize: 20 }} />
  <Modal title={t(editing ? 'Edit {resource}' : 'Create {resource}', { resource: t(kind === 'keys' ? 'API key' : kind === 'connections' ? 'connection' : 'proxy') })} visible={visible} confirmLoading={saving} onCancel={() => setVisible(false)} onOk={() => save()} unmountOnExit>
   <Form form={form} layout="vertical">
    <Form.Item field="name" label={t('Name')} rules={[{ required: true }]}><Input maxLength={120} /></Form.Item>
    {kind === 'keys' ? <>
     <Form.Item field="enabled" label={t('Enable')} triggerPropName="checked"><Switch /></Form.Item>
     <Form.Item field="connection_ids" label={t('Allowed connections')} extra={t('An empty selection grants access to no connections.')}><Select mode="multiple" options={connections.map((c) => ({ label: c.name, value: c.id }))} /></Form.Item>
     <Form.Item field="expires_at" label={t('Expiry (optional)')} extra={t('ISO 8601, e.g. 2030-01-01T00:00:00Z')}><Input /></Form.Item>
    </> : <>
     <Form.Item field="type" label={t('Type')} rules={[{ required: true }]}><Select disabled={editing?.type === 'colab'} options={kind === 'connections' ? connectionTypes : ['http', 'https', 'socks5', 'ssh']} onChange={(type) => { if (type === 'cloudflare_mcp' && !editing) form.setFieldValue('settings', '{}'); }} /></Form.Item>
     {kind === 'connections' && <Form.Item noStyle shouldUpdate={(previous, current) => previous.type !== current.type}>{(values) => values.type === 'cloudflare_mcp' ? <Alert type="info" content={t('Save this connection, then click Authorize. No API token is needed. Operations use the permissions granted on Cloudflare.')} style={{ marginBottom: 16 }} /> : null}</Form.Item>}
     <Form.Item field={kind === 'connections' ? 'proxy_id' : 'upstream_id'} label={kind === 'connections' ? t('Proxy (optional)') : t('Upstream proxy (optional)')}><Select allowClear options={proxies.filter((p) => kind !== 'proxies' || p.id !== editing?.id).map((p) => ({ label: p.name, value: p.id }))} /></Form.Item>
     {kind === 'connections' && <><Form.Item field="enabled" label={t('Enable')} triggerPropName="checked"><Switch /></Form.Item><Form.Item field="allow_anonymous" label={t('Allow through anonymous MCP listener')} triggerPropName="checked"><Switch /></Form.Item></>}
     <Form.Item noStyle shouldUpdate={(previous, current) => previous.type !== current.type || previous.enabled !== current.enabled}>{(values) => values.type === 'colab' ? <>
      <ColabSettings />
      {editing && <Button disabled={!values.enabled} loading={saving} onClick={() => void save(true)} style={{ marginTop: 12 }}>{t('Save and authorize')}</Button>}
     </> :
      <Form.Item field="settings" label={t('Protocol settings (JSON)')} extra={editing ? t('Leave blank to preserve encrypted settings. Existing credentials are not returned.') : t('Settings are encrypted before storage. See docs/protocols.md for protocol fields.')}><Input.TextArea rows={6} autoComplete="off" /></Form.Item>
     }</Form.Item>
    </>}
   </Form>
  </Modal>
  <Modal title={t('Copy your API key')} visible={Boolean(revealed)} footer={<Button type="primary" onClick={() => setRevealed('')}>{t('Done')}</Button>} onCancel={() => setRevealed('')}><Typography.Paragraph>{t('This key is shown once. Store it securely.')}</Typography.Paragraph><Input value={revealed} readOnly onFocus={(event) => event.target.select()} /></Modal>
 </Card>;
}

function Protected({ kind, children }: { kind: Kind | 'storage' | 'calls' | 'access'; children?: ReactNode }) { return sessionStorage.getItem('connkit.admin.token') ? <AdminShell>{children || (kind === 'storage' ? <StoragePage /> : kind === 'calls' ? <CallsPage /> : kind === 'access' ? <AccessPage /> : <ResourcePage key={kind} kind={kind} />)}</AdminShell> : <Navigate to="/login" replace />; }
export function App() { return <I18nProvider><BrowserRouter><Routes><Route path="/login" element={<Login />} /><Route path="/argo/:id" element={<Protected kind="connections"><ArgoPage /></Protected>} /><Route path="/oauth/cloudflare/callback" element={<CloudflareCallback />} />{(['connections', 'proxies', 'keys', 'storage', 'calls', 'access'] as (Kind | 'storage' | 'calls' | 'access')[]).map((kind) => <Route key={kind} path={`/${kind}`} element={<Protected kind={kind} />} />)}<Route path="*" element={<Navigate to="/connections" replace />} /></Routes></BrowserRouter></I18nProvider>; }
