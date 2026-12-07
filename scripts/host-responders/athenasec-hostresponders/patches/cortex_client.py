import httpx

class HttpCortexClient:
    def __init__(self, base_url: str, api_key: str, responder_id: str,
                 http_client: httpx.Client | None = None, verify=True):
        self.base_url = base_url.rstrip('/')
        self.api_key = api_key
        self.responder_id = responder_id
        self.http_client = http_client if http_client is not None else httpx.Client(timeout=45.0,verify=verify)

    def run_responder(self,action: str,target: str) -> dict:
        if action not in {'block_ip','unblock_ip','verify_block_ip'}:
            raise ValueError(f'Unsupported Cortex action: {action}')
        headers={'Authorization':f'Bearer {self.api_key}','Content-Type':'application/json'}
        resp=self.http_client.post(f'{self.base_url}/api/responder/{self.responder_id}/run',
                                   headers=headers,json={'data':target,'dataType':'ip'})
        resp.raise_for_status()
        job=resp.json()
        if not isinstance(job,dict) or not isinstance(job.get('id'),str):
            raise RuntimeError('Cortex response missing job ID')
        job_id=job['id']
        # Wait for a completed responder report before treating any action as successful.
        report_response=self.http_client.get(
            f'{self.base_url}/api/job/{job_id}/waitreport',
            headers=headers,params={'atMost':'30second'},timeout=45.0)
        report_response.raise_for_status()
        completed=report_response.json()
        if not isinstance(completed,dict) or completed.get('status')!='Success':
            raise RuntimeError(f'Cortex responder job did not succeed: {str(completed.get("status") if isinstance(completed,dict) else completed)[:100]}')
        report=completed.get('report')
        if not isinstance(report,dict) or report.get('success') is not True:
            raise RuntimeError('Cortex responder report failed or is missing')
        full=report.get('full')
        if not isinstance(full,dict) or full.get('target')!=target or not isinstance(full.get('blocked'),bool):
            raise RuntimeError('Cortex responder returned incomplete or mismatched enforcement evidence')
        if action=='block_ip' and not full['blocked']:
            raise RuntimeError('IP block not verified by host firewall')
        if action=='unblock_ip' and full['blocked']:
            raise RuntimeError('IP unblock not verified by host firewall')
        return report
