import { useEffect, useState } from 'react';
import { Alert, Button, Form, Input, InputNumber, Modal, Popconfirm, Select, Space, Switch, Tabs, Tag, Typography } from '@arco-design/web-react';
import { useI18n } from '../shared/i18n';
import { errorMessage } from '../shared/i18n/core';
import { request } from '../shared/api/request';

type Status = { authorized: boolean; refreshable: boolean; account_email?: string; expiry?: string };
type Flow = { authorization_url: string; state: string };

export function ColabSettings() {
 const { t } = useI18n();
 return <>
  <Form.Item field="group" label={t('Group (optional)')}><Input maxLength={120} /></Form.Item>
  <Form.Item field="colab.default_accelerator" label={t('Default accelerator')} initialValue="NONE">
   <Select options={['NONE', 'T4', 'L4', 'G4', 'A100', 'H100', 'V5E1', 'V6E1']} />
  </Form.Item>
  <Form.Item field="colab.default_high_mem" label={t('High memory by default')} triggerPropName="checked" initialValue={false}><Switch /></Form.Item>
  <Form.Item field="colab.max_session_ttl_minutes" label={t('Maximum session lifetime (minutes)')} initialValue={60} rules={[{ required: true }]}>
   <InputNumber min={1} max={720} precision={0} />
  </Form.Item>
  <Alert type="info" content={t('Save before authorizing Google. Sessions consume Compute Units until stopped. Prefer colab_run for single jobs.')} />
 </>;
}

export function ColabAuthorization({ id, onClose }: { id: number; onClose: () => void }) {
 const { t } = useI18n();
 const base = `/connections/${id}/colab`;
 const [status, setStatus] = useState<Status>();
 const [busy, setBusy] = useState(false);
 const [error, setError] = useState('');
 const [flow, setFlow] = useState<Flow>();
 const [code, setCode] = useState('');
 const [adc, setADC] = useState('');

 async function perform(action: 'status' | 'start' | 'exchange' | 'import' | 'clear') {
  setBusy(true);
  setError('');
  try {
   if (action === 'start') {
    const { data } = await request.post(`${base}/oauth/start`);
    const url = new URL(data.data.authorization_url);
    if (url.origin !== 'https://accounts.google.com' || !data.data.state || url.searchParams.get('state') !== data.data.state) throw new Error(t('Invalid Google authorization link'));
    setFlow(data.data);
    setCode('');
    return;
   }
   if (action === 'exchange') await request.post(`${base}/oauth/exchange`, { state: flow?.state, code: code.trim() }, { timeout: 45000 });
   if (action === 'import') await request.post(`${base}/credentials/import`, JSON.parse(adc));
   if (action === 'clear') await request.delete(`${base}/credentials`);
   if (action !== 'status') {
    setFlow(undefined);
    setCode('');
    setADC('');
    setStatus(undefined);
   }
   const { data } = await request.get(`${base}/status`);
   setStatus(data.data);
  } catch (e) { setError(errorMessage(e)); }
  finally { setBusy(false); }
 }
 useEffect(() => { void perform('status'); }, [id]);
 return <Modal title={t('Google Colab authorization')} visible onCancel={onClose} footer={<Button onClick={onClose}>{t('Done')}</Button>}>
  <Space direction="vertical" style={{ width: '100%' }}>
   <Space wrap>
    {status && <>
     <Tag color={status.authorized ? 'green' : 'gray'}>{status.authorized ? t('Authorized') : t('Not authorized')}</Tag>
     {status.refreshable && <Tag color="blue">{t('Refreshable')}</Tag>}
     {status.account_email}
    </>}
    <Button size="small" disabled={busy} onClick={() => void perform('status')}>{t('Refresh')}</Button>
   </Space>
   {status?.expiry && <Typography.Text>{t('Access token expires {date}', { date: new Date(status.expiry).toLocaleString() })}</Typography.Text>}
   {error && <Alert type="error" content={error} />}
   <Tabs>
    <Tabs.TabPane key="oauth" title="Google OAuth">
     <Space direction="vertical" style={{ width: '100%' }}>
      <Button disabled={busy} onClick={() => void perform('start')}>{t('Start Google authorization')}</Button>
      {flow && <>
       <a href={flow.authorization_url} target="_blank" rel="noopener noreferrer">{t('Open Google and copy the verification code')}</a>
       <Input.Password autoComplete="off" placeholder={t('Verification code (valid for 10 minutes)')} value={code} onChange={setCode} />
       <Button type="primary" disabled={!code.trim() || busy} onClick={() => void perform('exchange')}>{t('Submit code')}</Button>
      </>}
     </Space>
    </Tabs.TabPane>
    <Tabs.TabPane key="adc" title={t('Import Google ADC')}>
     <Space direction="vertical" style={{ width: '100%' }}>
      <Typography.Text>{t('Paste authorized_user JSON with Colab and userinfo.email scopes. Credentials are encrypted on the server.')}</Typography.Text>
      <Input.TextArea rows={5} autoComplete="off" spellCheck={false} placeholder="application_default_credentials.json" value={adc} onChange={setADC} />
      <Button type="primary" disabled={!adc.trim() || busy} onClick={() => void perform('import')}>{t('Import Google ADC')}</Button>
     </Space>
    </Tabs.TabPane>
   </Tabs>
   <Typography.Text type="secondary">{t('Test after authorization. Stop all sessions before changing or clearing credentials. Revoke upstream access in Google.')}</Typography.Text>
   {(status?.authorized || flow) && <Popconfirm title={t('Remove local Google credentials and pending authorization?')} onOk={() => perform('clear')}>
    <Button status="danger" disabled={busy}>{t('Clear credentials')}</Button>
   </Popconfirm>}
  </Space>
 </Modal>;
}
